// main.cpp - XexTool v6.3's command line: a small built-in getopt and main().
// Rewritten by hand from the disassembly (00401000 getopt, 00401470 main). Every check, message and
// the order things happen in are the original's; only names and structure are new.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <direct.h>      // _mkdir
#include <iostream>
#include "xextool.h"

static const char BANNER[] = "XexTool v6.3  -  xorloser 2006-2011 (Build Fri Oct 14 16:31:54 2011)";

static const char USAGE[] =
    "Usage:    XexTool <options> <xex filename>\n"
    "Options:\n"
    "          -l = print extended info list about xex file\n"
    "          -p <xexp filename> = patch xex with xexp\n"
    "          -b <base filename> = dump basefile from xex\n"
    "          -i <idc filename>  = dump basefile info to idc file\n"
    "          -d <res. dirname>  = dump all resources to a dir (can be '.')\n"
    "          -o <xex filename>  = output altered xex to a new file\n"
    "          -a <bounding path> = add bounding path to xex location\n"
    "          -u = fix patch updated xex to not require separate patch file\n"
    "          -s = do special xex specific patches (0/1/2/4/8/10/.../80000000)\n"
    "               bitflags are used to select one or more patches at a time\n"
    "               0 = list all patches for an xex\n"
    "              -1 = do all possible patches\n"
    "               1 = patch #1\n"
    "               2 = patch #2\n"
    "               4 = patch #3 (yes #3, not 4, because its a bitflag)\n"
    "          -r = remove xex limitations (a/m/r/b/d/i/y/v/k/l/c/z)\n"
    "               a = remove all limits (same as \"mrbdiyvklcz\")\n"
    "               m = remove media limits (all media)\n"
    "               r = remove region limits (all regions)\n"
    "               b = remove bounding pathname\n"
    "               d = remove bounding device id\n"
    "               i = remove console id restriction\n"
    "               y = remove dates restriction\n"
    "               v = remove keyvault privileges restriction\n"
    "               k = remove signed keyvault only limitation\n"
    "               l = remove minimum library version limitations\n"
    "               c = remove required revocation check\n"
    "               z = zero the media id\n"
    "          -m = force output xex machine format (d/r) (0=d, 1=r)\n"
    "               d = force output xex to be devkit\n"
    "               r = force output xex to be retail\n"
    "          -c = force output xex compression format (u/c/b) (0=u, 1=c)\n"
    "               u = force output xex to be uncompressed (no zeroed data)\n"
    "               c = force output xex to be compressed\n"
    "               b = force output xex to be binary (has zeroed data)\n"
    "          -e = force output xex encryption format (u/e) (0=u, 1=e)\n"
    "               u = force output xex to be uncrypted\n"
    "               e = force output xex to be encrypted\n"
    "          -x = xml output options (a/b/d/i/m/n/p/r/t/x)\n"
    "               a = extract everything\n"
    "               b = extract basefile type (ie dll, exe, patch, other)\n"
    "               d = extract media id\n"
    "               i = extract game icon\n"
    "               m = extract game supported medias\n"
    "               n = extract game name\n"
    "               p = extract bounding path\n"
    "               r = extract game supported regions\n"
    "               t = extract title id\n"
    "               x = extract xex machine format (retail or devkit xbox360)\n"
    "\n"
    "If \"-o\" is not used, the original xex file will be altered.\n"
    "Multiple options can be given at once, eg: \"-m d -r mrl\".\n"
    "If no options are given, a shortened xex info list will be printed.\n";

// =============================================================================================
// getopt (00401000): POSIX-style, with the option string built in. Options may be grouped ("-lu"),
// an argument may be attached ("-rmr") or the next word ("-r mr"). "--" ends the options.
// Returns the option letter, '?' for an unknown option or a missing argument, -1 at the end.

static int         g_optind;     // 0046B3F4  index of the next argv word; 0 = start over
static const char *g_nextchar;   // 0046B3F8  rest of the current option group
static const char *g_optarg;     // the option's argument; at the end, the first non-option word

static const char OPTION_STRING[] = "lp:b:i:d:o:a:us:r:m:c:e:x:";

static int getopt(int argc, const char **argv)
{
    const char *p = g_nextchar;
    if (g_optind == 0)
        p = g_nextchar = nullptr;
    g_optarg = nullptr;

    if (p == nullptr || *p == '\0') {
        // Start on the next word.
        if (g_optind == 0)
            g_optind = 1;
        if (g_optind >= argc || argv[g_optind][0] != '-' || argv[g_optind][1] == '\0') {
            g_optarg = (g_optind < argc) ? argv[g_optind] : nullptr;
            return -1;
        }
        const char *word = argv[g_optind++];
        if (strcmp(word, "--") == 0) {
            g_optarg = (g_optind < argc) ? argv[g_optind] : nullptr;
            return -1;
        }
        p = word + 1;
    }

    char c = *p;
    g_nextchar = p + 1;
    const char *spec = strchr(OPTION_STRING, c);
    if (spec == nullptr || c == ':')
        return '?';
    if (spec[1] != ':')
        return c;                         // a flag
    if (*g_nextchar != '\0') {            // argument attached: "-rmr"
        g_optarg = g_nextchar;
        g_nextchar = nullptr;
        return c;
    }
    if (g_optind < argc) {                // argument is the next word: "-r mr"
        g_optarg = argv[g_optind++];
        return c;
    }
    return '?';
}

// =============================================================================================
// main (00401470)

// Everything the command line asked for. The original keeps these as 40 separate bool locals.
struct Options {
    bool printBanner = true;        // cleared by -x so the XML is the only output after loading
    bool writeOutput = false;       // set by every option that changes the xex
    bool printShortInfo = false;    // "XexTool <file>" with no options
    bool printExtendedInfo = false; // -l
    bool patch = false;             // -p
    bool dumpBasefile = false;      // -b
    bool dumpIdc = false;           // -i
    bool dumpResources = false;     // -d
    bool outputToNewFile = false;   // -o
    bool addBoundingPath = false;   // -a
    bool fixUpdatedXex = false;     // -u
    bool specialPatches = false;    // -s
    uint32_t specialPatchMask = 0;

    // -r
    bool removeMediaLimit = false, removeRegionLimit = false, removeBoundingPath = false,
         removeDeviceId = false, removeConsoleIds = false, removeDates = false,
         removeKeyvaultPrivileges = false, removeSignedKeyvaultOnly = false,
         removeLibraryVersions = false, removeRevocationCheck = false, zeroMediaId = false;
    // -m, -c, -e
    bool forceDevkit = false, forceRetail = false;
    bool forceUncompressed = false, forceCompressed = false, forceBinary = false;
    bool forceUnencrypted = false, forceEncrypted = false;
    // -x
    bool xml = false;
    bool xmlBasefileType = false, xmlMediaId = false, xmlIcon = false, xmlMedias = false,
         xmlName = false, xmlBoundingPath = false, xmlRegions = false, xmlTitleId = false,
         xmlMachineFormat = false;
};

static bool Has(const char *arg, const char *letter) { return strstr(arg, letter) != nullptr; }

static int Fail(const char *message)
{
    printf("%s\n", BANNER);
    printf("%s", message);
    return 1;
}

// One <Media> line per allowed media type bit, in the original's order. v6.3 stores each line whole
// ("        <Media format=\"string\">Hard Disk</Media>\n" and so on, likewise for <Region>); printing the name
// through "%s" gives the same bytes (tools/check_xml_lines.py checks every name).
static const struct { uint32_t bit; const char *name; } MEDIA_TYPES[] = {
    { 0x00000001, "Hard Disk" },
    { 0x00000002, "DVD-X2 (Xbox1 Original Disc)" },
    { 0x00000004, "DVD / CD" },
    { 0x00000008, "DVD5" },
    { 0x00000010, "DVD9" },
    { 0x00000020, "System Flash" },
    { 0x00000080, "Memory Unit" },
    { 0x00000100, "Usb Mass Storage" },
    { 0x00000200, "Networked SMB Share" },
    { 0x00000400, "Direct from Ram" },
    { 0x00000800, "Ram Drive" },
    { 0x00001000, "Secure Virtual Optical Device" },
    { 0x00002000, "Wireless N Storage" },
    { 0x00004000, "System Extended Partition" },
    { 0x00008000, "System Auxillary Partition" },
    { 0x01000000, "Insecure Package (\"CONS\")" },
    { 0x02000000, "Savegame Package (\"CONS\")" },
    { 0x04000000, "Locally Signed Package (\"CONS\")" },
    { 0x08000000, "Live Signed Package (\"LIVE\")" },
    { 0x10000000, "Xbox Package (\"PIRS\")" },
};
static const uint32_t UNKNOWN_MEDIA_BITS = 0xE0FF0040;

static const struct { uint32_t mask; const char *name; } REGIONS[] = {
    { 0x000000FF, "North America" },
    { 0x00000100, "Japan" },
    { 0x00000200, "China" },
    { 0x0000FC00, "Rest of Asia" },
    { 0x00010000, "Australia / New Zealand" },
    { 0x00FE0000, "Rest of Europe" },
    { 0xFF000000, "Rest of the World" },
};

static void PrintXml(const Options &opt, Xex &xex);

int main(int argc, const char **argv)
{
    if (argc == 1) {
        printf("%s\n", BANNER);
        printf("%s\n", USAGE);
        return 1;
    }

    Options opt;
    // Fixed 264-byte buffers, filled with an unchecked strcpy as in the original.
    char xexPath[264], patchPath[264], basefilePath[264], idcPath[264], resourceDir[264],
         outputPath[264], boundingPath[264];

    if (argc > 2) {
        for (int c; (c = getopt(argc, argv)) != -1; ) {
            const char *arg = g_optarg;
            switch (c) {
            case '?':
                printf("%s\n", BANNER);
                printf("Error unknown option \"%s\"\n", argv[g_optind - 1]);
                return 1;

            case 'a':
                opt.addBoundingPath = opt.writeOutput = true;
                strcpy(boundingPath, arg);
                break;
            case 'b':
                opt.dumpBasefile = true;
                strcpy(basefilePath, arg);
                break;
            case 'd':
                opt.dumpResources = true;
                strcpy(resourceDir, arg);
                if (strlen(resourceDir) != 0 && resourceDir[strlen(resourceDir) - 1] == '\\')
                    resourceDir[strlen(resourceDir) - 1] = '\0';
                break;
            case 'i':
                opt.dumpIdc = true;
                strcpy(idcPath, arg);
                break;
            case 'l':
                opt.printExtendedInfo = true;
                break;
            case 'o':
                opt.outputToNewFile = opt.writeOutput = true;
                strcpy(outputPath, arg);
                break;
            case 'p':
                opt.patch = opt.writeOutput = true;
                strcpy(patchPath, arg);
                break;
            case 'u':
                opt.fixUpdatedXex = true;
                break;
            case 's':
                opt.specialPatches = true;
                opt.specialPatchMask = (uint32_t)strtol(arg, nullptr, 16);
                break;

            case 'c':
                if (Has(arg, "u")) opt.forceUncompressed = true;
                if (Has(arg, "c")) opt.forceCompressed = true;
                if (Has(arg, "b")) opt.forceBinary = true;
                if (Has(arg, "0")) opt.forceUncompressed = true;
                if (Has(arg, "1")) opt.forceCompressed = true;
                if (opt.forceUncompressed + opt.forceCompressed + opt.forceBinary > 1)
                    return Fail("Error trying to force to more than one compression format\n");
                opt.writeOutput = true;
                break;
            case 'e':
                if (Has(arg, "d")) opt.forceUnencrypted = true;
                if (Has(arg, "u")) opt.forceUnencrypted = true;
                if (Has(arg, "e")) opt.forceEncrypted = true;
                if (Has(arg, "0")) opt.forceUnencrypted = true;
                if (Has(arg, "1")) opt.forceEncrypted = true;
                if (opt.forceUnencrypted && opt.forceEncrypted)
                    return Fail("Error trying to force to more than one encryption format\n");
                opt.writeOutput = true;
                break;
            case 'm':
                if (Has(arg, "d")) opt.forceDevkit = true;
                if (Has(arg, "r")) opt.forceRetail = true;
                if (Has(arg, "0")) opt.forceDevkit = true;
                if (Has(arg, "1")) opt.forceRetail = true;
                if (opt.forceDevkit && opt.forceRetail)
                    return Fail("Error trying to force to more than one machine format\n");
                opt.writeOutput = true;
                break;

            case 'r':
                if (Has(arg, "a")) {
                    opt.removeMediaLimit = opt.removeRegionLimit = opt.removeBoundingPath =
                    opt.removeDeviceId = opt.removeConsoleIds = opt.removeDates =
                    opt.removeKeyvaultPrivileges = opt.removeSignedKeyvaultOnly =
                    opt.removeLibraryVersions = opt.removeRevocationCheck = opt.zeroMediaId = true;
                }
                if (Has(arg, "m")) opt.removeMediaLimit = true;
                if (Has(arg, "r")) opt.removeRegionLimit = true;
                if (Has(arg, "b")) opt.removeBoundingPath = true;
                if (Has(arg, "d")) opt.removeDeviceId = true;
                if (Has(arg, "i")) opt.removeConsoleIds = true;
                if (Has(arg, "y")) opt.removeDates = true;
                if (Has(arg, "v")) opt.removeKeyvaultPrivileges = true;
                if (Has(arg, "k")) opt.removeSignedKeyvaultOnly = true;
                if (Has(arg, "l")) opt.removeLibraryVersions = true;
                if (Has(arg, "c")) opt.removeRevocationCheck = true;
                if (Has(arg, "z")) opt.zeroMediaId = true;
                opt.writeOutput = true;
                break;

            case 'x':
                if (Has(arg, "b")) opt.xmlBasefileType = true;
                if (Has(arg, "d")) opt.xmlMediaId = true;
                if (Has(arg, "i")) opt.xmlIcon = true;
                if (Has(arg, "m")) opt.xmlMedias = true;
                if (Has(arg, "n")) opt.xmlName = true;
                if (Has(arg, "p")) opt.xmlBoundingPath = true;
                if (Has(arg, "r")) opt.xmlRegions = true;
                if (Has(arg, "t")) opt.xmlTitleId = true;
                if (Has(arg, "x")) opt.xmlMachineFormat = true;
                if (Has(arg, "a")) {
                    opt.xmlBasefileType = opt.xmlMediaId = opt.xmlIcon = opt.xmlMedias =
                    opt.xmlName = opt.xmlBoundingPath = opt.xmlRegions = opt.xmlTitleId =
                    opt.xmlMachineFormat = true;
                }
                opt.xml = true;
                opt.printBanner = false;
                break;

            default:
                break;
            }
        }
    }
    if (opt.printBanner)
        printf("%s\n", BANNER);

    // The xex file name: the only argument, or the one word left after the options.
    if (argc == 2) {
        opt.printShortInfo = true;
        strcpy(xexPath, argv[1]);
    } else {
        if (g_optind >= argc) {
            printf("No xex filename specified\n");
            return 1;
        }
        if (g_optind + 1 < argc) {
            printf("Extra params specified at the end of the command line\n");
            return 1;
        }
        strcpy(xexPath, argv[g_optind]);
    }

    Xex xex;
    printf("Reading and parsing input xex file...\n");
    if (!Xex_Load(xexPath, &xex)) {
        printf("Error reading xex file %s\n", xexPath);
        if (!xex.compressionDelta)
            return 2;
        // A delta patch fails to load its image but is still usable as a patch.
        printf("\"%s\" is a delta compressed patch file\n"
               "It's contents only make sense when used with the required xex file!\n\n", xexPath);
    }

    // -p: apply an .xexp patch, then replace the loaded xex with the result.
    if (opt.patch) {
        Xex patch;
        if (!Xex_Load(patchPath, &patch)) {
            printf("Error reading patch file %s\n", patchPath);
            return 2;
        }
        if (xex.modulePatch) {
            printf("Error can't patch a patch file! (%s is a patch file)\n", xexPath);
            return 3;
        }
        if (!patch.modulePatch) {
            printf("%s is not a patch file!\n", patchPath);
            return 3;
        }
        Xex patched;
        if (!Xex_IsPatchFor(&xex, &patch)) {
            printf("%s is not the correct patch file for %s\n", patchPath, xexPath);
            return 3;
        }
        Xex *out = &patched;
        if (!Xex_ApplyPatch(&patch, &out, &xex)) {
            printf("Error patching %s with %s\n", xexPath, patchPath);
            return 3;
        }
        Xex_Clear(&xex);
        Xex_Assign(&xex, &patched);
    }

    if (opt.addBoundingPath) {
        Xex_AddBoundingPath(boundingPath, &xex);
        printf("  added bounding path: %s\n", boundingPath);
    }

    if (opt.fixUpdatedXex && Xex_FixUpdatePaths(&xex))
        opt.writeOutput = true;

    if (opt.specialPatches) {
        uint32_t mask = opt.specialPatchMask;
        if (mask == 0)
            printf("Special patches available for this file are:\n");
        if (SpecialPatches_List(stdout, &xex, mask) && mask != 0)
            opt.writeOutput = true;
    }

    // -r: remove limits, in this fixed order.
    if (opt.removeMediaLimit) {
        xex.imageFlags &= ~XEX_IMAGE_XGD2_MEDIA_ONLY;
        xex.allowedMediaTypes = 0xFFFFFFFF;
        printf("  removed media limit\n");
    }
    if (opt.removeRegionLimit) {
        xex.gameRegions = 0xFFFFFFFF;
        printf("  removed region limit\n");
    }
    if (opt.removeBoundingPath) {
        Xex_RemoveBoundingPathLimit(&xex);
        printf("  removed bounding path limit\n");
    }
    if (opt.removeDeviceId) {
        Xex_RemoveDeviceIdLimit(&xex);
        printf("  removed bounding device id limit\n");
    }
    if (opt.removeConsoleIds) {
        Xex_RemoveConsoleIdRestriction(&xex);
        printf("  removed console id restriction\n");
    }
    if (opt.removeDates) {
        Xex_RemoveDateRestriction(&xex);
        printf("  removed date restriction\n");
    }
    if (opt.removeKeyvaultPrivileges) {
        Xex_RemoveKeyvaultPrivilegeRestriction(&xex);
        printf("  removed keyvault privilege restriction\n");
    }
    if (opt.removeSignedKeyvaultOnly) {
        xex.imageFlags &= ~XEX_IMAGE_SIGNED_KEYVAULT_ONLY;
        printf("  removed signed keyvault only limit\n");
    }
    if (opt.removeLibraryVersions) {
        // Keep each import library's minimum version but zero its build number
        // (version layout: major:4 minor:4 build:16 qfe:8).
        for (int i = 0; i < (int)xex.importLibraries.size(); ++i) {
            char name[64];
            uint32_t version, versionMin, id;
            uint8_t nameIndexLow;
            ByteBuf records;
            Xex_GetImportLibrary(&xex, i, name, &version, &versionMin, &records, &id, &nameIndexLow);
            versionMin &= 0xFF0000FF;
            Xex_SetImportLibrary(&xex, i, name, version, versionMin, records, id, nameIndexLow);
        }
        printf("  removed library version limit\n");
    }
    if (opt.removeRevocationCheck) {
        xex.imageFlags &= ~XEX_IMAGE_REVOCATION_CHECK_REQUIRED;
        printf("  removed required revocation check\n");
    }
    if (opt.zeroMediaId) {
        memset(xex.mediaId, 0, sizeof xex.mediaId);
        printf("  removed media id limit\n");
    }

    // -m, -c, -e: the output format. "Uncompressed" is compression type 1 (zero runs removed);
    // "binary" is type 0 (the raw image, zeros included).
    if (opt.forceDevkit) xex.devkitSigned = true;
    if (opt.forceRetail) xex.devkitSigned = false;
    if (opt.forceUncompressed) {
        xex.compressionNone = false;  xex.compressionBasic = true;
        xex.compressionNormal = false; xex.compressionDelta = false;
    }
    if (opt.forceBinary) {
        xex.compressionNone = true;   xex.compressionBasic = false;
        xex.compressionNormal = false; xex.compressionDelta = false;
    }
    if (opt.forceCompressed) {
        xex.compressionNone = false;  xex.compressionBasic = false;
        xex.compressionNormal = true;  xex.compressionDelta = false;
    }
    if (opt.forceUnencrypted) xex.encrypted = false;
    if (opt.forceEncrypted)   xex.encrypted = true;

    // Info lists.
    if (opt.printExtendedInfo || opt.printShortInfo) {
        printf("\n");
        if (opt.printExtendedInfo)
            Xex_PrintStaticLibraries(stdout, &xex);
        if (opt.printShortInfo)
            Xex_PrintInfo(&xex, stdout);
        printf("\n");
    }

    // Dumps.
    if (opt.dumpIdc) {
        if (Xex_DumpIdc(idcPath, &xex))
            printf("Successfully dumped basefile idc to %s\n", idcPath);
        else
            printf("Error dumping basefile idc to %s\n", idcPath);
    }
    if (opt.dumpBasefile) {
        if (Xex_DumpBasefile(basefilePath, &xex)) {
            printf("Successfully dumped basefile to %s\n", basefilePath);
            if (Pe_IsValid(&xex.basefile)) {
                printf("\n"
                       "Load basefile into IDA with the following details\n"
                       "DO NOT load as a PE or EXE file as the format is not valid\n"
                       "File Type:       Binary file\n"
                       "Processor Type:  PowerPC: ppc\n"
                       "Load Address:    0x%08X\n"
                       "Entry Point:     0x%08X\n",
                       xex.loadAddress, Xex_GetEntryPoint(&xex));
            }
        } else {
            printf("Error dumping basefile to %s\n", basefilePath);
        }
    }
    if (opt.dumpResources) {
        _mkdir(resourceDir);
        int count = (int)xex.resources.size();
        if (count != 0) {
            if (Xex_DumpResources(resourceDir, &xex))
                printf("Successfully dumped %d resource%s to %s\n", count, count > 1 ? "s" : "",
                       resourceDir);
            else
                printf("Error dumping resources to %s\n", resourceDir);
        } else {
            printf("File contains no resources\n");
        }
    }

    if (opt.xml)
        PrintXml(opt, xex);

    // Write the result over the input, or to the -o file.
    if (opt.writeOutput) {
        const char *outPath = opt.outputToNewFile ? outputPath : xexPath;
        printf("Creating and writing output xex file...\n");
        bool ok = false;
        if (FILE *f = fopen(outPath, "w+b")) {
            ok = Xex_Write(f, &xex);
            fclose(f);
        }
        if (ok) {
            printf("Successfully wrote altered xex to %s\n", outPath);
            const char *compression = xex.compressionNormal ? "compressed"
                                    : xex.compressionBasic  ? "uncompressed"
                                                            : "binary";
            printf("\n%s is %s %s %s.\n", outPath, xex.devkitSigned ? "devkit" : "retail",
                   xex.encrypted ? "encrypted" : "unencrypted", compression);
        } else {
            printf("Error writing altered xex to %s\n", outPath);
        }
    }
    return 0;
}

// -x: one <XexInfo> block on stdout.
static void PrintXml(const Options &opt, Xex &xex)
{
    printf("<XexInfo>\n");

    if (opt.xmlBasefileType) {
        printf("    <BasefileType format=\"string\">");
        if (xex.titleModule)      printf("Exe");
        else if (xex.dllModule)   printf("Dll");
        else if (xex.modulePatch) printf("Patch");
        else                      printf("Other");
        printf("</BasefileType>\n");
    }

    if (opt.xmlMediaId) {
        printf("    <MediaId format=\"hex\">");
        for (unsigned i = 0; i < 16; ++i)
            printf("%02X", xex.mediaId[i]);
        printf("</MediaId>\n");
    }

    if (opt.xmlIcon) {
        ByteBuf icon;
        if (Xex_GetGameIcon(&xex, &icon)) {
            printf("    <GameIcon format=\"base64\">\n");
            uint32_t size = (uint32_t)icon.size;
            uint8_t *bytes = new uint8_t[size];
            icon.Read(0, bytes, size);
            Base64Encode(bytes, bytes + size, nullptr, std::cout);
            delete[] bytes;
            printf("\n    </GameIcon>\n");
        }
    }

    if (opt.xmlMedias) {
        printf("    <GameMedias>\n");
        uint32_t media = xex.allowedMediaTypes;
        if ((xex.imageFlags & XEX_IMAGE_XGD2_MEDIA_ONLY) == 0 && media == 0xFFFFFFFF) {
            printf("        <Media format=\"string\">All</Media>\n");
        } else if (xex.imageFlags & XEX_IMAGE_XGD2_MEDIA_ONLY) {
            if (media & 4)
                printf("        <Media format=\"string\">DVD-XGD2 (Xbox360 Original Disc)</Media>\n");
            else
                printf("        <Media format=\"string\">Updated DVD-XGD2 (Updated version of Xbox360 Original Disc)</Media>\n");
        } else {
            for (const auto &m : MEDIA_TYPES)
                if (media & m.bit)
                    printf("        <Media format=\"string\">%s</Media>\n", m.name);
            if (media & UNKNOWN_MEDIA_BITS)
                printf("        <Media format=\"string\">Unknown Media: %08X</Media>\n",
                       media & UNKNOWN_MEDIA_BITS);
        }
        printf("    </GameMedias>\n");
    }

    char text[1028];
    if (opt.xmlName && Xex_GetGameName(&xex, text)) {
        // Printable ASCII as is; anything else, and the five XML specials, as &#n;. char is
        // signed, so bytes from 0x80 come out as negative numbers.
        printf("    <GameName format=\"string\">");
        for (const char *p = text; *p != '\0'; ++p) {
            int c = *p;
            if (c < 0x20 || c > 0x7E || c == '&' || c == '<' || c == '>' || c == '\'' || c == '"')
                printf("&#%d;", c);
            else
                putchar(c);
        }
        printf("</GameName>\n");
    }

    if (opt.xmlBoundingPath && xex.boundingPath != nullptr) {
        strncpy(text, xex.boundingPath, 1023);
        text[1023] = '\0';
        printf("    <BoundingPath>");
        printf("%s", text);
        printf("    </BoundingPath>\n");          // (the indent before the closing tag is original)
    }

    if (opt.xmlRegions) {
        printf("    <GameRegions>\n");
        if (xex.gameRegions == 0xFFFFFFFF) {
            printf("        <Region format=\"string\">All</Region>\n");
        } else {
            for (const auto &r : REGIONS)
                if (xex.gameRegions & r.mask)
                    printf("        <Region format=\"string\">%s</Region>\n", r.name);
        }
        printf("    </GameRegions>\n");
    }

    if (opt.xmlTitleId && xex.executionInfo != nullptr) {
        printf("    <TitleId format=\"hex\">");
        XexExecutionInfo info;
        Xex_GetExecutionInfo(&xex, &info);
        printf("%08X", info.titleId);             // the original prints its 4 bytes high to low
        printf("</TitleId>\n");
    }

    if (opt.xmlMachineFormat) {
        printf("    <MachineFormat format=\"string\">");
        printf(xex.devkitSigned ? "Devkit" : "Retail");
        printf("</MachineFormat>\n");
    }

    printf("</XexInfo>\n");
}
