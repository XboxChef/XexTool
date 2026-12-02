// xecrypt.cpp - the XeCrypt-style signature code: the rotate-sum digest of the signed header area,
// the signature block format, checking a signature with g_xexPublicKey, and preparing one for the
// devkit key. Numbers are "BnQw" (see xextool.h): qword 0 is the least significant one and each
// qword is stored big-endian. Everything but BnQw_ModMul goes through OpenSSL 0.9.8's BIGNUM code.
#include <cstring>
#include <vector>
#include <openssl/bn.h>
#include <openssl/rc4.h>
#include <openssl/sha.h>
#include "xextool.h"

// 0041E680
uint64_t LoadBE64(const uint8_t *p)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; i++)
        value = (value << 8) | p[i];
    return value;
}

// 0041E710
void StoreBE64(uint8_t *p, uint64_t value)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t Rotl64(uint64_t value, int bits)
{
    return (value << bits) | (value >> (64 - bits));
}

// 004148A0 XeCrypt_RotSum: folds `qwordCount` big-endian qwords into the 4-qword state (two sums
// with carry and two differences with borrow, each rotated after every qword).
static void XeCrypt_RotSum(uint8_t state[32], const uint8_t *data, int qwordCount)
{
    uint64_t sumHigh = LoadBE64(state);
    uint64_t sum = LoadBE64(state + 8);
    uint64_t diffHigh = LoadBE64(state + 16);
    uint64_t diff = LoadBE64(state + 24);
    for (int i = 0; i < qwordCount; i++, data += 8) {
        uint64_t value = LoadBE64(data);
        sum += value;
        if (sum < value)                // carry
            sumHigh++;
        diff -= value;
        if (diff > value)               // compares with `value`, not with the old difference
            diffHigh--;
        sum = Rotl64(sum, 29);
        diff = Rotl64(diff, 31);
    }
    StoreBE64(state, sumHigh);
    StoreBE64(state + 8, sum);
    StoreBE64(state + 16, diffHigh);
    StoreBE64(state + 24, diff);
}

// 00414A10 XeCrypt_RotSumSha
void XeCrypt_RotSumSha(uint32_t digestOut[5], uint32_t size, const uint8_t *data)
{
    uint8_t rotSum[32] = {};
    XeCrypt_RotSum(rotSum, data, (int32_t)size >> 3);
    XeCrypt_RotSum(rotSum, nullptr, 0);     // no qwords: stores the state back unchanged

    SHA_CTX sha;
    SHA1_Init(&sha);
    SHA1_Update(&sha, rotSum, 32);
    SHA1_Update(&sha, rotSum, 32);
    SHA1_Update(&sha, data, size);
    SHA1_Update(&sha, nullptr, 0);
    for (int i = 0; i < 32; i++)
        rotSum[i] = (uint8_t)~rotSum[i];
    SHA1_Update(&sha, rotSum, 32);
    SHA1_Update(&sha, rotSum, 32);

    uint8_t digest[20];
    SHA1_Final(digest, &sha);
    memcpy(digestOut, digest, 20);
}

// 0041E7A0: reverses the order of `qwordCount` qwords in place (bytes within a qword stay put),
// turning a BnQw number into one big-endian byte string and back.
static void BnQw_ReverseQwords(int qwordCount, uint8_t *qwords)
{
    uint8_t *low = qwords;
    uint8_t *high = qwords + 8 * (qwordCount - 1);
    for (; low < high; low += 8, high -= 8) {
        uint8_t saved[8];
        memcpy(saved, low, 8);
        memcpy(low, high, 8);
        memcpy(high, saved, 8);
    }
}

// 0041E7E0: two's complement negation in place.
static void BnQw_Negate(uint8_t *qwords, int qwordCount)
{
    for (int i = 0; i < qwordCount * 8; i++)
        qwords[i] = (uint8_t)~qwords[i];
    for (int i = 0; i < qwordCount; i++) {
        uint64_t value = LoadBE64(qwords + 8 * i) + 1;
        StoreBE64(qwords + 8 * i, value);
        if (value != 0)                 // no carry into the next qword
            break;
    }
}

// 0041E8E0
static void BnQw_ToBN(int qwordCount, BIGNUM *bn, const uint8_t *qwords)
{
    if (qwordCount <= 0) {
        BN_zero(bn);                    // ossl_bn_lib_4272F0 = BN_set_word(bn, 0); no caller gets here
        return;
    }
    std::vector<uint8_t> bytes(qwords, qwords + 8 * qwordCount);
    BnQw_ReverseQwords(qwordCount, bytes.data());
    BN_bin2bn(bytes.data(), 8 * qwordCount, bn);
}

// 0041E950: writes `bn` as `qwordCount` qwords. Keeps only the low qwords when it is longer, and
// stores a negative number as its two's complement.
static void BnQw_FromBN(uint8_t *qwords, int qwordCount, const BIGNUM *bn)
{
    if (qwordCount <= 0)
        return;
    int byteCount = BN_num_bytes(bn);
    int neededQwords = (byteCount + 7) >> 3;
    memset(qwords, 0, 8 * qwordCount);
    if (neededQwords <= qwordCount) {
        BN_bn2bin(bn, qwords + 8 * qwordCount - byteCount);
    } else {
        std::vector<uint8_t> bytes(8 * neededQwords);
        BN_bn2bin(bn, bytes.data() + 8 * neededQwords - byteCount);
        memcpy(qwords, bytes.data() + 8 * (neededQwords - qwordCount), 8 * qwordCount);
    }
    BnQw_ReverseQwords(qwordCount, qwords);
    if (BN_is_negative(bn))
        BnQw_Negate(qwords, qwordCount);
}

// 0041EA40 BnQw_Mul. (Return values of BN_CTX_new and BN_mul are not checked.)
void BnQw_Mul(int qwordCount, uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM bnA, bnB, product;
    BN_init(&bnA);
    BN_init(&bnB);
    BN_init(&product);
    BnQw_ToBN(qwordCount, &bnA, a);
    BnQw_ToBN(qwordCount, &bnB, b);
    BN_mul(&product, &bnA, &bnB, ctx);
    BnQw_FromBN(out, 2 * qwordCount, &product);
    BN_free(&bnA);
    BN_free(&bnB);
    BN_free(&product);
    BN_CTX_free(ctx);
}

// 0041EB00: out (32 qwords) = value (64 qwords) mod modulus (32 qwords); false if the modulus is
// zero. (BN_div's own result is not checked.)
static bool BnQw_ModReduce(const uint8_t value[512], const uint8_t modulus[256], uint8_t out[256])
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM bnValue, bnModulus, remainder;
    BN_init(&bnValue);
    BN_init(&bnModulus);
    BN_init(&remainder);
    BnQw_ToBN(64, &bnValue, value);
    BnQw_ToBN(32, &bnModulus, modulus);

    bool ok = !BN_is_zero(&bnModulus);
    if (ok) {
        BN_div(nullptr, &remainder, &bnValue, &bnModulus, ctx);
        BnQw_FromBN(out, 32, &remainder);
    }
    BN_free(&bnValue);
    BN_free(&bnModulus);
    BN_free(&remainder);
    BN_CTX_free(ctx);
    return ok;
}

// 0041EFF0 BnQw_ModExp. The result is stored even when BN_mod_exp fails.
bool BnQw_ModExp(uint8_t *out, const uint8_t *base, const uint8_t *exponent, const uint8_t *modulus)
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM result, bnBase, bnExponent, bnModulus;
    BN_init(&result);
    BN_init(&bnBase);
    BN_init(&bnExponent);
    BN_init(&bnModulus);
    BnQw_ToBN(32, &bnBase, base);
    BnQw_ToBN(32, &bnExponent, exponent);
    BnQw_ToBN(32, &bnModulus, modulus);

    bool ok = false;
    if (!BN_is_zero(&bnModulus)) {
        ok = BN_mod_exp(&result, &bnBase, &bnExponent, &bnModulus, ctx) != 0;   // 00427820
        BnQw_FromBN(out, 32, &result);
    }
    BN_free(&result);
    BN_free(&bnBase);
    BN_free(&bnExponent);
    BN_free(&bnModulus);
    BN_CTX_free(ctx);
    return ok;
}

// 00420130: compares a and b qword by qword from qword 0 up, loading each qword in host
// (little-endian) order: 1 if a's is greater, -1 if b's is, 0 if all are equal. For BnQw numbers
// that is not their numeric order; only the == 0 result means what it says.
static int BnQw_Compare(const uint8_t *a, const uint8_t *b, int qwordCount)
{
    for (int i = 0; i < qwordCount; i++) {
        uint64_t qwordA, qwordB;
        memcpy(&qwordA, a + 8 * i, 8);
        memcpy(&qwordB, b + 8 * i, 8);
        if (qwordB > qwordA)
            return -1;
        if (qwordB < qwordA)
            return 1;
    }
    return 0;
}

// 0041F130: n^-1 mod 2^64 for an odd n, by Newton's iteration (each step doubles the correct
// low bits: 5, 10, 20, 40, 80). Returns it byte-swapped: the original passes it through
// LoadBE64, and XeSig_Verify swaps it back the same way.
static uint64_t BnQw_InverseMod2To64(uint64_t n)
{
    uint64_t inverse = (3 * n) ^ 2;     // right in the low 5 bits
    uint64_t error = 1 - n * inverse;
    for (int bits = 5; bits < 32; bits *= 2) {
        inverse *= error + 1;
        error *= error;
    }
    inverse *= error + 1;
    return LoadBE64((const uint8_t *)&inverse);
}

// x + y + carry; `carry` (0 or 1) becomes the carry out.
static uint64_t AddWithCarry(uint64_t x, uint64_t y, uint64_t &carry)
{
    uint64_t sum = x + y + carry;
    carry = (sum < x || (sum == x && carry != 0)) ? 1 : 0;
    return sum;
}

// x - y - borrow; `borrow` (0 or 1) becomes the borrow out.
static uint64_t SubWithBorrow(uint64_t x, uint64_t y, uint64_t &borrow)
{
    uint64_t difference = x - y - borrow;
    borrow = (difference > x || (difference == x && borrow != 0)) ? 1 : 0;
    return difference;
}

// The high qword of x * y. The original gets it from BnQw_Mul over one qword each (OpenSSL), and the
// low qword from a plain 64-bit multiply.
static uint64_t MulHigh64(uint64_t x, uint64_t y)
{
    uint8_t qwordX[8], qwordY[8], product[16];
    StoreBE64(qwordX, x);
    StoreBE64(qwordY, y);
    BnQw_Mul(1, product, qwordX, qwordY);
    return LoadBE64(product + 8);
}

// 0041F1D0 BnQw_ModMul: out = a * b / 2^2048 mod modulus, a Montgomery product over 32 qwords, with
// `inverse` = modulus^-1 mod 2^64. The sums of a * b[i] and of m * modulus are kept apart, in two
// 33-qword accumulators that both shift down a qword per round, and subtracted at the end; the
// modulus is added back when the difference is negative. There is no final "subtract the modulus
// if too big" step: for a, b < modulus the difference is already within (-modulus, modulus).
// `out` is only written at the end, so it may be `a` or `b`. (The original inlines every
// byte-order conversion; the readable version uses LoadBE64/StoreBE64.)
void BnQw_ModMul(const uint8_t *a, const uint8_t *b, uint8_t *out, uint64_t inverse, const uint8_t *modulus)
{
    uint64_t products[33] = {};     // sum of a * b[i], native qwords, qword 0 lowest
    uint64_t reductions[33] = {};   // sum of m * modulus
    uint64_t a0TimesInverse = LoadBE64(a) * inverse;

    for (int i = 0; i < 32; i++) {
        uint64_t bi = LoadBE64(b + 8 * i);
        // m makes the lowest qword of the new products and reductions equal, so that qword can be
        // dropped from both (it is the one at index 0 below, which is never read).
        uint64_t m = (products[1] - reductions[1]) * inverse + bi * a0TimesInverse;
        uint64_t productCarry = 0;
        uint64_t reductionCarry = 0;
        for (int j = 0; j < 32; j++) {
            uint64_t aj = LoadBE64(a + 8 * j);
            uint64_t high = MulHigh64(bi, aj);
            uint64_t value = products[j + 1] + aj * bi;
            if (value < products[j + 1])
                high++;
            value += productCarry;
            if (value < productCarry)
                high++;
            products[j] = value;
            productCarry = high;

            uint64_t nj = LoadBE64(modulus + 8 * j);
            high = MulHigh64(m, nj);
            value = reductions[j + 1] + nj * m;
            if (value < reductions[j + 1])
                high++;
            value += reductionCarry;
            if (value < reductionCarry)
                high++;
            reductions[j] = value;
            reductionCarry = high;
        }
        products[32] = productCarry;
        reductions[32] = reductionCarry;
    }

    // The result is products[1..32] - reductions[1..32]. Find its sign, comparing from qword 32 down.
    int top = 32;
    while (top >= 1 && products[top] == reductions[top])
        top--;
    bool negative = top >= 1 && products[top] < reductions[top];

    uint64_t carry = 0;
    uint64_t borrow = 0;
    for (int k = 0; k < 32; k++) {
        uint64_t value = products[k + 1];
        if (negative)
            value = AddWithCarry(value, LoadBE64(modulus + 8 * k), carry);
        StoreBE64(out + 8 * k, SubWithBorrow(value, reductions[k + 1], borrow));
    }
}

// 0041ED60 XeSig_Format: the expected 256-byte signature block for a SHA-1 digest (PSS-like:
// 8 zero bytes, the digest and the salt hashed into H; the data before H masked with RC4 keyed
// by H), turned into BnQw order.
static void XeSig_Format(uint8_t block[256], const char *salt, const uint8_t digest[20])
{
    memset(block, 0, 224);
    block[224] = 1;
    memcpy(block + 225, salt, 10);
    block[255] = 0xBC;

    SHA_CTX sha;
    SHA1_Init(&sha);
    SHA1_Update(&sha, block, 8);        // 8 zero bytes
    SHA1_Update(&sha, digest, 20);
    SHA1_Update(&sha, salt, 10);
    uint8_t hash[20];
    SHA1_Final(hash, &sha);
    memcpy(block + 235, hash, 20);

    RC4_KEY rc4;
    RC4_set_key(&rc4, 20, block + 235);
    RC4(&rc4, 235, block, block);
    block[0] &= 0x7F;
    BnQw_ReverseQwords(32, block);      // inlined in the original
}

// Both signature functions refuse a key that is not 32 qwords or whose exponent is not 3 or 65537.
static bool IsUsableKey(const XeRsaPublicKey2048 &key, uint32_t *exponent)
{
    if (Swap32(key.qwordCount) != 0x20)
        return false;
    *exponent = Swap32(key.publicExponent);
    return *exponent == 3 || *exponent == 65537;
}

// 0041EC10 XeSig_FormatForSign
bool XeSig_FormatForSign(uint8_t signature[256], const uint8_t *digest, const char *salt)
{
    const XeRsaPublicKey2048 &key = g_devkitPublicKey;
    uint32_t exponent;
    if (!IsUsableKey(key, &exponent))
        return false;

    XeSig_Format(signature, salt, digest);
    // Goes on only when BnQw_Compare puts the modulus below the block, which (see above) is a
    // test of their lowest qwords' bytes, not of their size.
    if (BnQw_Compare(key.modulus, signature, 32) >= 0)
        return false;

    // factor = 2^((exponent - 1) * 2048) mod n, the power of 2^2048 that XeSig_Verify's
    // Montgomery products divide out.
    uint8_t factor[256] = {};
    StoreBE64(factor, (exponent << 11) - 2048);
    uint8_t product[512];               // first the base 2, then the 64-qword product
    memset(product, 0, 256);
    StoreBE64(product, 2);
    if (!BnQw_ModExp(factor, product, factor, key.modulus))
        return false;

    BnQw_Mul(32, product, factor, signature);
    return BnQw_ModReduce(product, key.modulus, signature);
}

// 0041EEB0 XeSig_Verify: raises the signature to the public exponent with Montgomery products
// (square-and-multiply for exponents of the form 2^k + 1), leaving the result in `signature`,
// and compares it with the block XeSig_Format builds for the digest.
bool XeSig_Verify(uint8_t signature[256], const uint8_t *digest, const char *salt)
{
    const XeRsaPublicKey2048 &key = g_xexPublicKey;
    uint32_t exponent;
    if (!IsUsableKey(key, &exponent))
        return false;

    uint64_t inverseSwapped = BnQw_InverseMod2To64(LoadBE64(key.modulus));
    uint64_t inverse = LoadBE64((const uint8_t *)&inverseSwapped);

    uint8_t work[256];
    memcpy(work, signature, 256);
    for (int bits = (int)exponent >> 1; bits != 0; bits >>= 1)
        BnQw_ModMul(work, work, work, inverse, key.modulus);
    BnQw_ModMul(work, signature, signature, inverse, key.modulus);

    XeSig_Format(work, salt, digest);
    return BnQw_Compare(work, signature, 32) == 0;
}
