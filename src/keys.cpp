// keys.cpp - the key material in the original's .data (004676E0..004682FF) and Keys_Unscramble
// (0041E3C0), which undoes its XOR scrambling once before main. The scrambled initial contents are
// not copied into this source (they include an RSA private key); `py -I tools/keys_ranges.py
// unpacked/xextool.exe` reads and unscrambles them from the exe.
#include <cstddef>
#include "xextool.h"

static_assert(sizeof(XeRsaPublicKey2048) == 272, "XECRYPT_RSAPUB_2048 layout");
static_assert(sizeof(XeRsaPrivateKey2048) == 1232, "0x4D0 bytes, as unscrambled by 0041E3C0");

// In the order they sit in .data. Before Keys_Unscramble runs, every byte i of each range is
// XORed with (0xFF - i) & 0xFF.
uint32_t            g_xexMagic;              // 004676E0  "XEX2"
uint8_t             g_xexKeyRetail[16];      // 004676E4
uint8_t             g_xexKeyRetailMfg[16];   // 004676F4
uint8_t             g_xexKeyDevkit[16];      // 00467704  all zeros
uint8_t             g_xexKeyDevkitMfg[16];   // 00467714  all zeros
char                g_sigSaltXex[10];        // 00467724  "XBOX360XEX"; then 2 bytes it leaves alone (EB EB)
char                g_sigSaltXexAlt[10];     // 00467730  "XBOXREVXEX"; then EB and 5 zero bytes, left alone
XeRsaPublicKey2048  g_xexPublicKey;          // 00467740
XeRsaPublicKey2048  g_devkitPublicKey;       // 00467850
XeRsaPrivateKey2048 g_unusedPrivateKey;      // 00467960  all zeros
XeRsaPrivateKey2048 g_devkitPrivateKey;      // 00467E30
static bool         g_keysUnscrambled;       // 0046B40C

// XORs `size` bytes with FF, FE, FD, ...; the mask wraps back to FF after 256 bytes.
static void Unscramble(void *data, size_t size)
{
    uint8_t *bytes = (uint8_t *)data;
    uint8_t mask = 0xFF;
    for (size_t i = 0; i < size; i++)
        bytes[i] ^= mask--;
}

// 0041E3C0: unscrambles every range above, once. The original unrolls the magic and the two salts
// into single-byte XORs in a scheduled order; the result is the same.
void Keys_Unscramble()
{
    if (g_keysUnscrambled)
        return;
    Unscramble(&g_xexMagic, 4);
    Unscramble(g_xexKeyRetail, 16);
    Unscramble(g_xexKeyDevkit, 16);
    Unscramble(g_xexKeyRetailMfg, 16);
    Unscramble(g_xexKeyDevkitMfg, 16);
    Unscramble(g_sigSaltXex, 10);
    Unscramble(g_sigSaltXexAlt, 10);
    Unscramble(&g_xexPublicKey, 272);
    Unscramble(&g_devkitPublicKey, 272);
    Unscramble(&g_unusedPrivateKey, 1232);
    Unscramble(&g_devkitPrivateKey, 1232);
    g_keysUnscrambled = true;
}

// 0044ABB0: a C++ dynamic initializer (its pointer is in the CRT's initializer table at 0044B1A0,
// which _initterm runs before main). Its destructor is empty (0044AC70, registered with atexit).
namespace {
struct KeysUnscrambler {
    KeysUnscrambler() { Keys_Unscramble(); }
    ~KeysUnscrambler() {}
} g_keysUnscrambler;
}
