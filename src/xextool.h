// xextool.h - prototypes of XexTool v6.3's own functions that are called from another file.
// Each line gives the original address and the file that holds the readable version ("todo" = not
// rewritten yet; the name then comes from the pseudocode). Several original calls pass a pointer to a
// one-field wrapper holding the Xex* (or the ByteBuf*); here they take the object pointer directly.
#pragma once
#include <cstdint>
#include <cstdio>
#include <ostream>
#include "xex_types.h"

// Image flags (Xex::imageFlags, from the security info) that main.cpp edits or prints.
enum : uint32_t {
    XEX_IMAGE_XGD2_MEDIA_ONLY          = 0x00000008,  // XML: "DVD-XGD2 (Xbox360 Original Disc)"
    XEX_IMAGE_SIGNED_KEYVAULT_ONLY     = 0x00008000,  // -r k "signed keyvault only limit"
    XEX_IMAGE_PAGE_SIZE_4KB            = 0x10000000,
    XEX_IMAGE_REVOCATION_CHECK_REQUIRED = 0x80000000, // -r c "required revocation check"
};

// --- loading and patching ---------------------------------------------------------------------
bool Xex_Load(const char *path, Xex *xex);                             // 00413C50  xex_load.cpp
bool Xex_Parse(ByteBuf *formatInfoOut, Xex *xex, XexCtx *ctx, const ByteBuf &file,
               uint32_t *imageSizeOut);                                // 00414CD0  xex_parse.cpp
bool Xex_SetBasefile(Xex *xex, const ByteBuf &image);                  // 0040BFE0  xex_load.cpp
bool Xex_IsPatchFor(const Xex *base, const Xex *patch);                // 004116C0  xex_patch.cpp
// Builds *out from base + patch. Fails if *out is base, patch isn't a patch or base is one.
bool Xex_ApplyPatch(const Xex *patch, Xex *const *out, const Xex *base); // 00411950  xex_patch.cpp
// -u ("fix patch updated xex to not require separate patch file"): rewrites "update:" paths in the
// basefile's .rdata to "D:", as ASCII and as big-endian UTF-16. Was SpecialPatches_IsAvailable.
bool Xex_FixUpdatePaths(Xex *xex);                                     // 00403F30  special_patches.cpp
// -s: mask 0 lists the patches for this file; otherwise applies the selected bits. True if one matched.
bool SpecialPatches_List(FILE *out, Xex *xex, uint32_t mask);          // 00403C00  special_patches.cpp

// --- PE sections (pe.cpp) ----------------------------------------------------------------------
// The section helpers take a pointer to this one-field struct, as in the original.
struct PeImage { const ByteBuf *image; };
int32_t Pe_GetSectionCount(const ByteBuf &image);                      // inlined
bool Pe_GetSectionHeader(const PeImage *pe, int32_t index, ByteBuf *header);        // 00414030
bool Pe_GetSectionName(const PeImage *pe, int32_t index, char name[9]);             // 004140A0
bool Pe_GetSectionVirtualAddress(const PeImage *pe, int32_t index, uint32_t *address); // 00414190
bool Pe_GetSectionVirtualSize(const PeImage *pe, int32_t index, uint32_t *size);    // 00414240
bool Pe_GetSectionCharacteristics(const PeImage *pe, int32_t index, uint32_t *characteristics); // 004142F0

// --- editing (xex_edit.cpp unless noted) --------------------------------------------------------
void Xex_AddBoundingPath(const char *path, Xex *xex);                  // 0040C3C0  xex_parse_headers.cpp
void Xex_RemoveBoundingPathLimit(Xex *xex);                            // 0040C3A0  xex_parse_headers.cpp
void Xex_RemoveDeviceIdLimit(Xex *xex);                                // 0040C410
void Xex_RemoveKeyvaultPrivilegeRestriction(Xex *xex);                 // 0040C970
void Xex_RemoveDateRestriction(Xex *xex);                              // 0040C9F0
void Xex_RemoveConsoleIdRestriction(Xex *xex);                         // 0040CFB0
bool Xex_GetImportLibrary(const Xex *xex, int index, char name[64], uint32_t *version,
                          uint32_t *versionMin, ByteBuf *records, uint32_t *id,
                          uint8_t *nameIndexLow);                      // 0040C560
bool Xex_SetImportLibrary(Xex *xex, int index, const char *name, uint32_t version,
                          uint32_t versionMin, const ByteBuf &records, uint32_t id,
                          uint8_t nameIndexLow);                       // 0040C6D0 (was ..MinVersion)
bool Xex_GetExecutionInfo(const Xex *xex, XexExecutionInfo *out);      // 0040CD20 (was Xex_GetMachineFormat)
uint32_t Xex_GetEntryPoint(const Xex *xex);                            // 0040C140
bool Pe_IsValid(const ByteBuf *image);                                 // 004143A0 (was Xex_GetLoadAddress)

// --- printing and dumping -----------------------------------------------------------------------
void Xex_PrintStaticLibraries(FILE *out, const Xex *xex);              // 00409430  xex_info.cpp (-l)
void Xex_PrintInfo(const Xex *xex, FILE *out);                         // 00407BE0  xex_info.cpp (-i)
void Xex_PrintGameRatings(const XexGameRatings *ratings, FILE *out);  // 00409900  xex_info.cpp
bool Xex_DumpIdc(const char *path, const Xex *xex);                    // 00410710  xex_edit.cpp
bool Xex_WriteIdc(const Xex *xex, FILE *out);                          // 00410770  xex_idc.cpp
bool Xex_DumpBasefile(const char *path, const Xex *xex);               // 0040A930  xex_edit.cpp
bool Xex_WriteBasefile(const Xex *xex, FILE *out);                     // 0040A970  xex_resource.cpp
bool Xex_DumpResources(const char *dir, const Xex *xex);               // 00413960  xex_resource.cpp
bool Xex_GetGameName(const Xex *xex, char *name);                      // 0040AF10  xex_resource.cpp
bool Xex_GetGameIcon(const Xex *xex, ByteBuf *icon);                   // 0040AFC0  xex_resource.cpp
void Base64Encode(const uint8_t *begin, const uint8_t *end, const char *lineBreak,
                  std::ostream &out);                                  // 00403560  base64.cpp

// --- writing ------------------------------------------------------------------------------------
bool Xex_Write(FILE *f, const Xex *xex);                               // 00412730  xex_edit.cpp
// Builds the whole output file in memory; *data is new[]-allocated.
bool Xex_BuildImage(const Xex *xex, uint8_t **data, uint32_t *size);   // 004127B0  xex_write.cpp (was Xex_Write__4127B0)
// Pe_IsValid and an entry point that is neither 0 nor the load address itself.
bool Xex_HasEntryPoint(const Xex *xex);                                // 0040C0B0  xex_write.cpp
bool Xex_GetUnknownHeader(const Xex *xex, XexHeaderEntry *entry, int index,
                          ByteBuf *data);                              // 0040D0B0  xex_write.cpp

// --- LZX compressor (lzx_encoder.cpp), used by the LZX packer (Xex_PackLzx 0041DCC0, xex_write.cpp) ---
#include "lzx_encoder.h"

// Writes the optional header directory at `directory` and the header data blocks at `data`.
void Xex_WriteOptionalHeaders(XexCtx *ctx, XexHeaderEntry *directory, uint8_t *data,
                              uint32_t dataSize, uint32_t dataOffset); // 00417EC0  xex_write_headers.cpp
bool Xex_GetResource(const Xex *xex, uint32_t *size, uint32_t *address, char name[9],
                     int index);                                       // 0040C1E0  xex_write_headers.cpp
bool Xex_GetStaticLibrary(const Xex *xex, uint16_t version[4], char name[9],
                          int index);                                  // 0040CB20  xex_write_headers.cpp

// --- byte order (xex_parse.cpp) -------------------------------------------------------------------
inline uint32_t Swap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24);
}
void SwapFileHeader(XexFileHeader *header);                            // 00415670 (copy: 00415720)
void SwapSecurityInfo(XexSecurityInfo *info);                          // 00415930 (copy: 00415B00)

// --- keys and signatures (keys.cpp) -------------------------------------------------------------------
// Key material. Stored XOR-scrambled with FF FE FD ... and unscrambled once by Keys_Unscramble
// (0041E3C0) before main; the names describe the unscrambled values. All RSA fields are big-endian.
struct XeRsaPublicKey2048 {         // XECRYPT_RSAPUB_2048, 272 bytes
    uint32_t qwordCount;            // 0x20: 32 qwords = 2048 bits
    uint32_t publicExponent;        // 3
    uint64_t reserved;
    uint8_t  modulus[256];
};
struct XeRsaPrivateKey2048 {        // 1232 bytes
    uint32_t qwordCount;            // 0x20
    uint32_t publicExponent;        // 3
    uint64_t reserved;
    uint8_t  modulus[256];          // +0x010
    uint8_t  crtParts[640];         // +0x110: filled; (?) P, Q, DP, DQ, CR as in XECRYPT_RSAPRV_2048. Unused here.
    uint8_t  privateExponent[256];  // +0x390: what the devkit signer raises to (BnQw_ModExp)
    uint8_t  zero[64];              // +0x490: all zeros
};
extern uint32_t            g_xexMagic;            // 004676E0  "XEX2"
extern uint8_t             g_xexKeyRetail[16];    // 004676E4  the well-known retail XEX2 AES key
extern uint8_t             g_xexKeyRetailMfg[16]; // 004676F4  used when image flags & 6 (xenia's XEX1 key)
extern uint8_t             g_xexKeyDevkit[16];    // 00467704  all zeros
extern uint8_t             g_xexKeyDevkitMfg[16]; // 00467714  all zeros
// The salts are 10 bytes with no terminating zero.
extern char                g_sigSaltXex[10];      // 00467724  "XBOX360XEX"
extern char                g_sigSaltXexAlt[10];   // 00467730  "XBOXREVXEX": image flags bit 31 (revocation check)
extern XeRsaPublicKey2048  g_xexPublicKey;        // 00467740  XeSig_Verify checks signatures with it
extern XeRsaPublicKey2048  g_devkitPublicKey;     // 00467850  same modulus as g_devkitPrivateKey
extern XeRsaPrivateKey2048 g_unusedPrivateKey;    // 00467960  all zeros; only Keys_Unscramble touches it
extern XeRsaPrivateKey2048 g_devkitPrivateKey;    // 00467E30  signs devkit images (SignDevkit, xex_write.cpp)
void Keys_Unscramble();                           // 0041E3C0  keys.cpp

// --- signatures and big numbers (xecrypt.cpp) -----------------------------------------------------
// A "BnQw" number is an array of 64-bit qwords, least significant qword first, each qword stored
// big-endian as on the console. The RSA keys above hold their moduli and exponents this way.
uint64_t LoadBE64(const uint8_t *p);                                                  // 0041E680
void StoreBE64(uint8_t *p, uint64_t value);                                            // 0041E710
// SHA-1 over the "rotate sums" of the data, the data itself, then the inverted rotate sums.
void XeCrypt_RotSumSha(uint32_t digestOut[5], uint32_t size, const uint8_t *data);   // 00414A10
// Checks a signature against g_xexPublicKey. Writes the RSA result over `signature` on the way
// (when the key checks pass), as the original does.
bool XeSig_Verify(uint8_t signature[256], const uint8_t *digest, const char *salt);   // 0041EEB0
// Builds the padded signature block for `digest` and multiplies it by 2^((e-1)*2048) mod n, so
// that raising it to the private exponent gives what XeSig_Verify accepts. Checks
// g_devkitPublicKey (00467850) first.
bool XeSig_FormatForSign(uint8_t signature[256], const uint8_t *digest, const char *salt); // 0041EC10
// out = base ^ exponent mod modulus over 32-qword numbers; false if the modulus is zero or
// OpenSSL fails.
bool BnQw_ModExp(uint8_t *out, const uint8_t *base, const uint8_t *exponent,
                 const uint8_t *modulus);                                              // 0041EFF0
// out = a * b / 2^2048 mod modulus (a Montgomery product over 32 qwords; `inverse` is
// modulus^-1 mod 2^64). `out` is written last, so XeSig_Verify can pass `a` or `b` as `out`.
void BnQw_ModMul(const uint8_t *a, const uint8_t *b, uint8_t *out, uint64_t inverse,
                 const uint8_t *modulus);                                              // 0041F1D0
// out (2 * qwordCount qwords) = a * b, through OpenSSL.
void BnQw_Mul(int qwordCount, uint8_t *out, const uint8_t *a, const uint8_t *b);       // 0041EA40
