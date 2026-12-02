// xex_idc.cpp - the -d idc output: an IDC script that lays out the basefile in IDA (sections, resources,
// imports, exports, register save/restore helpers). Rewritten by hand from XexTool v6.3.
// The long script texts below are generated from the exe's own bytes (tools/va_str.py --names
// tools/idc_names.txt); they are fprintf formats, so "%%" prints as "%".
#include <cstdio>
#include <cstring>
#include "xextool.h"

static const char kIdcHeader[] =   // 0x458ed0
    "//\n"
    "// Xbox360 Basefile Info - Created by XexTool\n"
    "//\n"
    "\n"
    "#include <idc.idc>\n"
    "#include <x360_imports.idc>\n"
    "\n"
    "\n";

static const char kIdcMakeNameForce[] =   // 0x458f38
    "static MakeNameForce(addr, name)\n"
    "{\n"
    "    auto num, name_fixed;\n"
    "    if( MakeNameEx(addr, name, SN_NOWARN) )\n"
    "        return;\n"
    "    for(num=0; num<999; num++)\n"
    "    {\n"
    "        name_fixed = form(\"%%s_%%d\", name, num);\n"
    "        if( MakeNameEx(addr, name_fixed, SN_NOWARN) )\n"
    "            return;\n"
    "    }\n"
    "}\n"
    "\n";

static const char kIdcGetSectionAddr[] =   // 0x459060
    "static GetSectionAddr(sectName)\n"
    "{\n"
    "\tauto seg_addr, seg_base;\n"
    "\tseg_base = SegByName(sectName);\n"
    "\treturn SegByBase(seg_base);\n"
    "}\n"
    "\n";

static const char kIdcSetupSection[] =   // 0x4590e0
    "static SetupSection(startAddr, endAddr, segClass, perms, name, base)\n"
    "{\n"
    "    SetSelector(base, 0);\n"
    "    SegCreate(startAddr, endAddr, base, 1, 3, 2);\n"
    "    SegClass(startAddr, segClass);\n"
    "    SegRename(startAddr, name);\n"
    "    SetSegmentAttr(startAddr, SEGATTR_PERM, perms); // 4=read, 2=write, 1=execute\n"
    "    SetSegmentAttr(startAddr, SEGATTR_FLAGS, 0x10); // SFL_LOADER\n"
    "    SegDefReg(startAddr, \"%%r26\", 0);\n"
    "    SegDefReg(startAddr, \"%%r27\", 0);\n"
    "    SegDefReg(startAddr, \"%%r28\", 0);\n"
    "    SegDefReg(startAddr, \"%%r29\", 0);\n"
    "    SegDefReg(startAddr, \"%%r30\", 0);\n"
    "    SegDefReg(startAddr, \"%%r31\", 0);\n"
    "}\n"
    "\n"
    "static SetupSections()\n"
    "{\n"
    "    auto addr;\n"
    "\n";

static const char kIdcSetupSectionsEnd[] =   // 0x4593a8
    "\n"
    "    // remove unused \"leftovers\" of the original binary segment\n"
    "    while( (addr = SegByBase(0)) != BADADDR )\n"
    "        DelSeg(addr, SEGMOD_KILL|SEGMOD_SILENT);\n"
    "}\n"
    "\n";

static const char kIdcRemoveEmptySections[] =   // 0x4594a8
    "static RemoveEmptySections()\n"
    "{\n"
    "    auto seg_addr, seg_num;\n"
    "    for(seg_num=0; seg_num<500; seg_num=seg_num+1)\n"
    "    {\n"
    "        seg_addr = GetSectionAddr(form( \"seg%%03d\", seg_num) );\n"
    "        if(seg_addr != -1)\n"
    "            SegDelete(seg_addr, 1);\n"
    "    }\n"
    "}\n"
    "\n"
    "\n";

static const char kIdcSetupImportFunc[] =   // 0x4595a8
    "static SetupImportFunc(importAddr, funcAddr, importNum, name)\n"
    "{\n"
    "    auto func_name;\n"
    "    func_name = DoNameGen(name, 0, importNum);\n"
    "\n"
    "    MakeNameForce(importAddr, \"__imp__\" + func_name);\n"
    "    MakeDword(importAddr);\n"
    "\n"
    "    PatchWord(funcAddr, 0x3860);\n"
    "    PatchWord(funcAddr + 4, 0x3880);\n"
    "    MakeUnknown(funcAddr, 0x10, 0); // DOUNK_SIMPLE\n"
    "    MakeCode(funcAddr);\n"
    "    MakeNameForce(funcAddr, func_name);\n"
    "    MakeFunction(funcAddr, funcAddr + 0x10);\n"
    "    SetFunctionFlags(funcAddr, FUNC_LIB);\n"
    "}\n"
    "\n";

static const char kIdcSetupImportData[] =   // 0x459798
    "static SetupImportData(importAddr, importNum, name)\n"
    "{\n"
    "    auto data_name;\n"
    "    data_name = DoNameGen(name, 0, importNum);\n"
    "\n"
    "    MakeNameForce(importAddr, data_name);\n"
    "    MakeDword(importAddr);\n"
    "}\n"
    "\n";

static const char kIdcSetupExportFunc[] =   // 0x459930
    "static SetupExportFunc(funcAddr, exportNum, funcName)\n"
    "{\n"
    "    MakeUnkn(funcAddr, 0);\n"
    "    MakeCode(funcAddr); \n"
    "    MakeNameForce(funcAddr, funcName);\n"
    "    MakeFunction(funcAddr, BADADDR);\n"
    "    AddEntryPoint(exportNum, funcAddr, funcName, 1);\n"
    "}\n"
    "\n";

static const char kIdcSetupExportData[] =   // 0x459a28
    "static SetupExportData(dataAddr, exportNum, name)\n"
    "{\n"
    "    auto data_name;\n"
    "    data_name = DoNameGen(name, 0, exportNum);\n"
    "\n"
    "    AddEntryPoint(exportNum, dataAddr, data_name, 0);\n"
    "    MakeNameForce(dataAddr, data_name);\n"
    "    MakeDword(dataAddr);\n"
    "}\n"
    "\n";

static const char kIdcSetupExportsBegin[] =   // 0x459b20
    "static SetupExports()\n"
    "{\n"
    "    auto name;\n"
    "    name = GetInputFile();\n"
    "\n";

static const char kIdcSetStartEntryPoint[] =   // 0x459bb0
    "\n"
    "    // set start entry point\n"
    "    SetupExportFunc(0x%08X, 0x%08X, \"start\");\n";

static const char kIdcSetupRegSaves[] =   // 0x459c60
    "static SetupRegSaves()\n"
    "{\n"
    "\tauto currAddr, i;\n"
    "\t\n"
    "\t// find all saves of gp regs\n"
    "\tfor(currAddr=0; currAddr != BADADDR; currAddr=currAddr+4)\n"
    "\t{\n"
    "\t\t// find \"std %%r14, -0x98(%%sp)\" followed by \"std %%r15, -0x90(%%sp)\"\n"
    "\t\tcurrAddr = FindBinary(currAddr, SEARCH_DOWN, \"F9 C1 FF 68 F9 E1 FF 70\");\n"
    "\t\tif(currAddr == BADADDR)\n"
    "\t\t\tbreak;\n"
    "\t\tfor(i=14; i<=31; i++)\n"
    "\t\t{\n"
    "\t\t\tMakeUnknown(currAddr, 4, 0); // DOUNK_SIMPLE\n"
    "\t\t\tMakeCode(currAddr);\n"
    "\t\t\tif(i != 31)\n"
    "\t\t\t\tMakeFunction(currAddr, currAddr + 4);\n"
    "\t\t\telse\n"
    "\t\t\t\tMakeFunction(currAddr, currAddr + 0x0C);\n"
    "\t\t\tMakeNameForce(currAddr, form(\"__savegprlr_%%d\", i));\n"
    "\t\t\tcurrAddr = currAddr + 4;\n"
    "\t\t}\n"
    "\t}\n"
    "\t\n"
    "\t// find all loads of gp regs\n"
    "\tfor(currAddr=0; currAddr != BADADDR; currAddr=currAddr+4)\n"
    "\t{\n"
    "\t\t// find \"ld  %%r14, var_98(%%sp)\" followed by \"ld  %%r15, var_90(%%sp)\"\n"
    "\t\tcurrAddr = FindBinary(currAddr, SEARCH_DOWN, \"E9 C1 FF 68 E9 E1 FF 70\");\n"
    "\t\tif(currAddr == BADADDR)\n"
    "\t\t\tbreak;\n"
    "\t\tfor(i=14; i<=31; i++)\n"
    "\t\t{\n"
    "\t\t\tMakeUnknown(currAddr, 4, 0); // DOUNK_SIMPLE\n"
    "\t\t\tMakeCode(currAddr);\n"
    "\t\t\tif(i != 31)\n"
    "\t\t\t\tMakeFunction(currAddr, currAddr + 4);\n"
    "\t\t\telse\n"
    "\t\t\t\tMakeFunction(currAddr, currAddr + 0x10);\n"
    "\t\t\tMakeNameForce(currAddr, form(\"__restgprlr_%%d\", i));\n"
    "\t\t\tcurrAddr = currAddr + 4;\n"
    "\t\t}\n"
    "\t}\n"
    "}\n"
    "\n";

static const char kIdcConvertToCode[] =   // 0x45a118
    "static ConvertToCode(startAddr, endAddr)\n"
    "{\n"
    "    auto addr;\n"
    "    if(startAddr == BADADDR || endAddr == BADADDR || startAddr>endAddr)\n"
    "        return;\n"
    "    \n"
    "    MakeUnknown(startAddr, endAddr-startAddr, 0); // DOUNK_SIMPLE\n"
    "    for(addr=startAddr&0xFFFFFFFC; addr<endAddr; addr=addr+4)\n"
    "    {\n"
    "        MakeCode(addr);\n"
    "    }\n"
    "    AnalyzeArea(startAddr, endAddr);\n"
    "}\n"
    "\n";

static const char kIdcMain[] =   // 0x45a280
    "static main()\n"
    "{\n"
    "    // ensure file was loaded in as binary\n"
    "    // if it was loaded in as PE then addresses will be incorrect\n"
    "    if( GetShortPrm(INF_FILETYPE) != FT_BIN )\n"
    "    {\n"
    "        Warning(\"The file must be loaded as a BINARY file to use this script.\\n\"\n"
    "                \"Close this database and create a new one, ensuring you\\n\"\n"
    "                \"select \\\"Binary File\\\" on IDAs \\\"Load a new file\\\" dialog.\");\n"
    "        return;\n"
    "    }\n"
    "    \n"
    "    // ensure file was loaded in as PPC\n"
    "    if( GetCharPrm(INF_PROCNAME+0) != 'P' ||\n"
    "        GetCharPrm(INF_PROCNAME+1) != 'P' ||\n"
    "        GetCharPrm(INF_PROCNAME+2) != 'C' ||\n"
    "        GetCharPrm(INF_PROCNAME+3) != '\\0' )\n"
    "    {\n"
    "        Warning(\"The file must be loaded for the PPC processor.\\n\"\n"
    "                \"Close this database and create a new one, ensuring you\\n\"\n"
    "                \"select \\\"PowerPC: ppc\\\" on IDAs \\\"Load a new file\\\" dialog.\");\n"
    "        return;\n"
    "    }\n"
    "\n"
    "    // set up resources\n"
    "    if( 1 == AskYN(0, \"Would you like to load reources as segments?\") )\n"
    "        SetupResources();\n"
    "\n"
    "    // set up sections\n"
    "    SetupSections();\n"
    "\n"
    "    // remove empty sections\n"
    "    RemoveEmptySections();\n"
    "\n"
    "    // analyse code\n"
    "    if( 1 == AskYN(1, \"Would you like to analyse the file as code?\") )\n"
    "        ConvertToCode( GetSectionAddr(\".text\"), SegEnd(GetSectionAddr(\".text\")) );\n"
    "\n"
    "    // set up imports\n"
    "    SetupImports();\n"
    "\n"
    "    // set up exports\n"
    "    SetupExports();\n"
    "\n"
    "    // set up exports by name\n"
    "    SetupExportsByName();\n"
    "\n"
    "    // setup all reg loads/stores\n"
    "    SetupRegSaves();\n"
    "\n"
    "    // done\n"
    "    Message(\"done\\n\\n\");\n"
    "}\n"
    "\n";

// True if `address` falls inside one of the resources; such a section is left to SetupResources.
static bool IsInsideResource(const Xex *xex, uint32_t address)
{
    for (int i = 0; i < (int)xex->resources.size(); ++i) {
        uint32_t size, start;
        char name[64];
        Xex_GetResource(xex, &size, &start, name, i);
        if (address >= start && address < start + size)
            return true;
    }
    return false;
}

// Part of 00410770: the setupImports_<lib>_<name>_<chunk>() functions for one import library, 256
// records per function. `records` holds the addresses of the library's import entries. An entry
// followed by one whose type byte is non-zero is a function (the second record is its thunk);
// otherwise it is data.
static void WriteImportChunks(FILE *out, const ByteBuf &image, uint32_t loadAddress, int library,
                              const char *name, const ByteBuf &records)
{
    int count = records.size / 4;
    char idcName[64];                                // the name with '.' made '_' (an IDC identifier)
    strcpy(idcName, name);
    for (char *p = idcName; *p != '\0'; ++p) {
        if (*p == '.')
            *p = '_';
    }

    for (int chunk = 0; chunk < count; chunk += 256) {
        fprintf(out, "static setupImports_%d_%s_%d()\n{\n", library, idcName, chunk / 256);
        int record = chunk;
        int slot = 1;
        do {
            if (record >= count)
                break;
            uint32_t entryAddress = records.ReadU32(record * 4);
            uint16_t ordinal = image.ReadBE16(entryAddress - loadAddress + 2);
            // The 256th slot is always written as data, even when the next record is its thunk.
            bool isFunction = false;
            uint32_t thunkAddress = 0;
            if (slot < 256) {
                thunkAddress = records.ReadU32((record + 1) * 4);    // zero past the last record
                uint8_t type;
                image.Read(thunkAddress - loadAddress, &type, 1);     // top byte of the BE32 entry
                // (the original also reads the thunk's ordinal here and drops it)
                isFunction = type != 0;
            }
            if (isFunction) {
                fprintf(out, "    SetupImportFunc(0x%08X, 0x%08X, 0x%03X, \"%s\");\n",
                        entryAddress, thunkAddress, ordinal, name);
                ++record;                            // the thunk record is used up too
                ++slot;
            } else {
                fprintf(out, "    SetupImportData(0x%08X,             0x%03X, \"%s\");\n",
                        entryAddress, ordinal, name);
            }
            ++record;
            ++slot;
        } while (slot < 257);
        fprintf(out, "}\n\n");
    }
}

// 00410770 (called by Xex_DumpIdc). False only if the basefile isn't a PE image or `out` can't seek.
bool Xex_WriteIdc(const Xex *xex, FILE *out)
{
    if (!Pe_IsValid(&xex->basefile) || fseek(out, 0, SEEK_SET) != 0)
        return false;

    ByteBuf image;
    image = xex->basefile;                           // the original works on a copy
    PeImage pe = { &image };
    uint32_t loadAddress = xex->loadAddress;

    fprintf(out, kIdcHeader);
    fprintf(out, kIdcMakeNameForce);
    fprintf(out, kIdcGetSectionAddr);
    fprintf(out, kIdcSetupSection);

    // --- SetupSections(): body. segmentBase is the IDA selector, shared with SetupResources.
    int segmentBase = 1;
    for (int index = 0; index < Pe_GetSectionCount(image); ++index) {
        char name[9];
        uint32_t address, size, characteristics;
        Pe_GetSectionName(&pe, index, name);
        Pe_GetSectionVirtualAddress(&pe, index, &address);
        Pe_GetSectionVirtualSize(&pe, index, &size);
        Pe_GetSectionCharacteristics(&pe, index, &characteristics);
        address += loadAddress;
        if (IsInsideResource(xex, address))
            continue;
        int perms = (characteristics & 0x20000000) ? 1 : 0;    // IMAGE_SCN_MEM_EXECUTE
        if (characteristics & 0x80000000)                       // IMAGE_SCN_MEM_WRITE
            perms |= 2;
        if (characteristics & 0x40000000)                       // IMAGE_SCN_MEM_READ
            perms |= 4;
        const char *segClass = (characteristics & 0x20000000) ? "CODE" : "DATA";
        fprintf(out, "    SetupSection(0x%08X, 0x%08X, \"%s\", %d, \"%s\", %d);\n",
                address, address + size, segClass, perms, name, segmentBase);
        ++segmentBase;
    }
    fprintf(out, kIdcSetupSectionsEnd);

    // --- SetupResources()
    fprintf(out, "static SetupResources()\n{\n");
    for (int i = 0; i < (int)xex->resources.size(); ++i) {
        uint32_t size, address;
        char name[64];
        Xex_GetResource(xex, &size, &address, name, i);
        fprintf(out, "    SetupSection(0x%08X, 0x%08X, \"DATA\", 4, \"%s\", %d);\n",
                address, address + size, name, segmentBase);
        ++segmentBase;
    }
    fprintf(out, "}\n\n");
    fprintf(out, kIdcRemoveEmptySections);

    // --- imports
    fprintf(out, kIdcSetupImportFunc);
    fprintf(out, kIdcSetupImportData);
    for (int library = 0; library < (int)xex->importLibraries.size(); ++library) {
        char name[64];
        uint32_t version, versionMin, id;
        uint8_t nameIndexLow;
        ByteBuf records;
        if (Xex_GetImportLibrary(xex, library, name, &version, &versionMin, &records, &id, &nameIndexLow))
            WriteImportChunks(out, image, loadAddress, library, name, records);
    }

    fprintf(out, "static SetupImports()\n{\n");
    for (int library = 0; library < (int)xex->importLibraries.size(); ++library) {
        char name[64];
        uint32_t version, versionMin, id;
        uint8_t nameIndexLow;
        ByteBuf records;
        if (!Xex_GetImportLibrary(xex, library, name, &version, &versionMin, &records, &id, &nameIndexLow))
            continue;
        int count = records.size / 4;
        for (char *p = name; *p != '\0'; ++p) {
            if (*p == '.')
                *p = '_';
        }
        for (int chunk = 0; chunk < count; chunk += 256)
            fprintf(out, "    setupImports_%d_%s_%d();\n", library, name, chunk / 256);
    }
    fprintf(out, "}\n\n\n");

    // --- SetupExports(): the XEX export table in the image. +32 image base >> 16, +36 count,
    // +40 first ordinal, +44 one address (minus the base) per ordinal; 0 means unused.
    fprintf(out, kIdcSetupExportFunc);
    fprintf(out, kIdcSetupExportData);
    fprintf(out, kIdcSetupExportsBegin);
    if (xex->exportTable != 0) {
        int32_t offset = xex->exportTable - loadAddress;
        int32_t count = image.ReadBE32(offset + 36);
        ByteBuf table;
        ByteBuf_CopyRange(table, image, offset, 4 * count + 44);          // inlined in the original
        uint32_t base = table.ReadBE32(32) << 16;
        uint32_t ordinal = table.ReadBE32(40);
        for (int32_t i = 0; i < count; ++i, ++ordinal) {
            uint32_t address = base + table.ReadBE32(44 + 4 * i);
            if (address != base)
                fprintf(out, "    SetupExportFunc(0x%08X, 0x%03X, DoNameGen(name, 0, 0x%03X));\n",
                        address, ordinal, ordinal);
        }
    }
    if (Xex_HasEntryPoint(xex)) {
        uint32_t entryPoint = Xex_GetEntryPoint(xex);                     // inlined twice
        fprintf(out, kIdcSetStartEntryPoint, Xex_GetEntryPoint(xex), entryPoint);
    }
    fprintf(out, "}\n\n");

    // --- SetupExportsByName(): a PE export directory (IMAGE_EXPORT_DIRECTORY) copied out of the
    // image; its RVAs are used as offsets into the copy.
    fprintf(out, "static SetupExportsByName()\n{\n");
    if (xex->exportsByName != nullptr) {
        ByteBuf dir;
        ByteBuf_CopyRange(dir, image, xex->exportsByName->offset, xex->exportsByName->size);  // inlined
        uint32_t ordinalBase  = dir.ReadU32(16);    // Base
        int32_t  nameCount    = dir.ReadU32(24);    // NumberOfNames
        uint32_t functions    = dir.ReadU32(28);    // AddressOfFunctions
        uint32_t names        = dir.ReadU32(32);    // AddressOfNames
        uint32_t nameOrdinals = dir.ReadU32(36);    // AddressOfNameOrdinals
        for (int32_t i = 0; i < nameCount; ++i) {
            // AddressOfFunctions is indexed by the name number here, not by the name's ordinal.
            uint32_t address = loadAddress + dir.ReadU32(functions + 4 * i);
            uint32_t ordinal = ordinalBase + dir.ReadU16(nameOrdinals + 2 * i);
            char name[256];
            sprintf(name, "export_by_name_%d", ordinal);   // always overwritten by the name below
            uint32_t nameOffset = dir.ReadU32(names + 4 * i);
            // Up to 256 bytes; a name with no NUL among them is left unterminated (as in v6.3).
            for (int n = 0; n < 256; ++n) {
                dir.Read(nameOffset + n, &name[n], 1);
                if (name[n] == '\0')
                    break;
            }
            fprintf(out, "    SetupExportFunc(0x%08X, 0x%03X, \"%s\");\n", address, ordinal, name);
        }
    }
    fprintf(out, "}\n\n");

    fprintf(out, kIdcSetupRegSaves);
    fprintf(out, kIdcConvertToCode);
    fprintf(out, kIdcMain);
    return true;
}
