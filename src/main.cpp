#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>
#include <string>
#include <fstream>

#pragma comment(lib, "ntdll.lib")

// ═══════════════════════════════════════════
// NT structures for handle hijacking
// ═══════════════════════════════════════════
#define SeDebugPriv 20
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ProcessHandleType 0x7
#define SystemHandleInformation 16

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWCH   Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID {
    PVOID UniqueProcess;
    PVOID UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    ULONG        ProcessId;
    BYTE         ObjectTypeNumber;
    BYTE         Flags;
    USHORT       Handle;
    PVOID        Object;
    ACCESS_MASK  GrantedAccess;
} SYSTEM_HANDLE, *PSYSTEM_HANDLE;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG         HandleCount;
    SYSTEM_HANDLE Handles[1];
} SYSTEM_HANDLE_INFORMATION, *PSYSTEM_HANDLE_INFORMATION;

typedef NTSTATUS(NTAPI* _NtDuplicateObject)(
    HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);

typedef NTSTATUS(NTAPI* _RtlAdjustPrivilege)(
    ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);

typedef NTSTATUS(NTAPI* _NtQuerySystemInformation)(
    ULONG, PVOID, ULONG, PULONG);

typedef NTSTATUS(NTAPI* _NtOpenProcess)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

// ═══════════════════════════════════════════
// Manual map structures
// ═══════════════════════════════════════════
typedef HMODULE(WINAPI* f_LoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI* f_GetProcAddress)(HMODULE, LPCSTR);
typedef BOOL(WINAPI* f_RtlAddFunctionTable)(PVOID, DWORD, DWORD64);
typedef BOOL(WINAPI* f_DllEntry)(HINSTANCE, DWORD, LPVOID);

struct MANUAL_MAPPING_DATA {
    f_LoadLibraryA        pLoadLibraryA;
    f_GetProcAddress      pGetProcAddress;
    f_RtlAddFunctionTable pRtlAddFunctionTable;
    HINSTANCE             hMod;
    BYTE*                 pbase;
    DWORD                 fdwReasonParam;
    LPVOID                reservedParam;
    BOOL                  SEHSupport;
};

#define RELOC_FLAG(x) ((x >> 12) == IMAGE_REL_BASED_DIR64)

// Shellcode declaration
void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData);
void __stdcall ShellcodeEnd();

// ═══════════════════════════════════════════
// Admin check
// ═══════════════════════════════════════════
bool IsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin;
}

// ═══════════════════════════════════════════
// Handle Hijacking
// ═══════════════════════════════════════════
HANDLE HijackProcessHandle(DWORD targetPid) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return nullptr;

    auto NtQuerySystemInformation = (_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    auto NtDuplicateObject = (_NtDuplicateObject)GetProcAddress(ntdll, "NtDuplicateObject");
    auto RtlAdjustPrivilege = (_RtlAdjustPrivilege)GetProcAddress(ntdll, "RtlAdjustPrivilege");

    if (!NtQuerySystemInformation || !NtDuplicateObject || !RtlAdjustPrivilege)
        return nullptr;

    BOOLEAN enabled = FALSE;
    RtlAdjustPrivilege(SeDebugPriv, TRUE, FALSE, &enabled);

    ULONG bufferSize = 0x10000;
    PSYSTEM_HANDLE_INFORMATION handleInfo = nullptr;

    while (true) {
        handleInfo = (PSYSTEM_HANDLE_INFORMATION)malloc(bufferSize);
        if (!handleInfo) return nullptr;

        NTSTATUS status = NtQuerySystemInformation(
            SystemHandleInformation, handleInfo, bufferSize, &bufferSize);
        if (NT_SUCCESS(status)) break;

        free(handleInfo);
        handleInfo = nullptr;
        bufferSize *= 2;
        if (bufferSize > 0x10000000) return nullptr;
    }

    HANDLE hTarget = nullptr;

    for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
        SYSTEM_HANDLE& handle = handleInfo->Handles[i];

        if (handle.ProcessId != targetPid) continue;
        if (handle.ObjectTypeNumber != ProcessHandleType) continue;

        ACCESS_MASK needed = PROCESS_VM_READ | PROCESS_VM_WRITE |
            PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;
        if ((handle.GrantedAccess & needed) != needed) continue;

        HANDLE hOwnerProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, handle.ProcessId);
        if (!hOwnerProcess) continue;

        HANDLE hDuplicated = nullptr;
        NTSTATUS status = NtDuplicateObject(
            hOwnerProcess, (HANDLE)handle.Handle,
            GetCurrentProcess(), &hDuplicated,
            PROCESS_ALL_ACCESS, 0, 0);

        CloseHandle(hOwnerProcess);

        if (NT_SUCCESS(status) && hDuplicated) {
            hTarget = hDuplicated;
            break;
        }
    }

    if (handleInfo) free(handleInfo);

    // Fallback
    if (!hTarget) {
        auto NtOpenProcess = (_NtOpenProcess)GetProcAddress(ntdll, "NtOpenProcess");
        if (NtOpenProcess) {
            CLIENT_ID cid{};
            cid.UniqueProcess = (PVOID)targetPid;
            OBJECT_ATTRIBUTES oa{};
            oa.Length = sizeof(oa);
            NTSTATUS status = NtOpenProcess(&hTarget, PROCESS_ALL_ACCESS, &oa, &cid);
            if (!NT_SUCCESS(status)) hTarget = nullptr;
        }
    }

    return hTarget;
}

// ═══════════════════════════════════════════
// Find process
// ═══════════════════════════════════════════
DWORD FindProcess(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                CloseHandle(snap);
                return pe.th32ProcessID;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return 0;
}

DWORD FindGameProcess() {
    DWORD pid = FindProcess("cs2.exe");
    if (!pid) pid = FindProcess("cs2_shim.exe");
    return pid;
}

DWORD WaitForGameProcess(int timeoutSec = 60) {
    auto start = GetTickCount64();
    while (true) {
        DWORD pid = FindGameProcess();
        if (pid) return pid;
        if (GetTickCount64() - start > (ULONGLONG)timeoutSec * 1000) return 0;
        Sleep(200);
    }
}

// ═══════════════════════════════════════════
// PE Validation
// ═══════════════════════════════════════════
bool ValidatePE(BYTE* data, SIZE_T size) {
    if (size < sizeof(IMAGE_DOS_HEADER)) return false;
    auto dos = (IMAGE_DOS_HEADER*)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return false;
    auto nt = (IMAGE_NT_HEADERS*)(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) return false;
    return true;
}

// ═══════════════════════════════════════════
// Manual Map
// ═══════════════════════════════════════════
bool ManualMap(HANDLE hProc, BYTE* pSrcData, SIZE_T fileSize) {
    if (!ValidatePE(pSrcData, fileSize)) {
        std::cout << "[-] Invalid PE file\n";
        return false;
    }

    auto pNtHeaders = (IMAGE_NT_HEADERS*)(pSrcData + ((IMAGE_DOS_HEADER*)pSrcData)->e_lfanew);
    auto pOptHeader = &pNtHeaders->OptionalHeader;
    auto pFileHeader = &pNtHeaders->FileHeader;

    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, nullptr,
        pOptHeader->SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pTargetBase) {
        std::cout << "[-] VirtualAllocEx failed: " << GetLastError() << "\n";
        return false;
    }

    DWORD oldp = 0;
    VirtualProtectEx(hProc, pTargetBase, pOptHeader->SizeOfImage,
        PAGE_EXECUTE_READWRITE, &oldp);

    MANUAL_MAPPING_DATA data{};
    data.pLoadLibraryA = (f_LoadLibraryA)LoadLibraryA;
    data.pGetProcAddress = (f_GetProcAddress)GetProcAddress;
    data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)RtlAddFunctionTable;
    data.pbase = pTargetBase;
    data.fdwReasonParam = DLL_PROCESS_ATTACH;
    data.reservedParam = nullptr;
    data.SEHSupport = TRUE;

    // Write header
    if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, 0x1000, nullptr)) {
        std::cout << "[-] Write header failed\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }

    // Write sections
    auto pSection = IMAGE_FIRST_SECTION(pNtHeaders);
    for (UINT i = 0; i < pFileHeader->NumberOfSections; i++, pSection++) {
        if (pSection->SizeOfRawData) {
            if (!WriteProcessMemory(hProc,
                pTargetBase + pSection->VirtualAddress,
                pSrcData + pSection->PointerToRawData,
                pSection->SizeOfRawData, nullptr)) {
                std::cout << "[-] Write section " << i << " failed\n";
                VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
                return false;
            }
        }
    }

    // Write mapping data
    BYTE* mappingData = (BYTE*)VirtualAllocEx(hProc, nullptr,
        sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mappingData) {
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }
    WriteProcessMemory(hProc, mappingData, &data, sizeof(data), nullptr);

    // Write shellcode
    SIZE_T shellcodeSize = (SIZE_T)((BYTE*)ShellcodeEnd - (BYTE*)Shellcode);
    if (shellcodeSize == 0 || shellcodeSize > 0x1000) shellcodeSize = 0x1000;

    void* pShellcode = VirtualAllocEx(hProc, nullptr, shellcodeSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pShellcode) {
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        return false;
    }
    WriteProcessMemory(hProc, pShellcode, (void*)Shellcode, shellcodeSize, nullptr);

    std::cout << "[*] Target base: 0x" << std::hex << (uintptr_t)pTargetBase << std::dec << "\n";

    // Execute
    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
        (LPTHREAD_START_ROUTINE)pShellcode, mappingData, 0, nullptr);
    if (!hThread) {
        DWORD err = GetLastError();
        std::cout << "[-] CreateRemoteThread failed: " << err << "\n";
        if (err == 5) std::cout << "    Run as Administrator!\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }

    // Wait for result with polling
    MANUAL_MAPPING_DATA result{};
    int waitCount = 0;
    while (waitCount < 1000) {
        ReadProcessMemory(hProc, mappingData, &result, sizeof(result), nullptr);
        if (result.hMod != nullptr) break;

        DWORD exitCode = 0;
        GetExitCodeThread(hThread, &exitCode);
        if (exitCode != STILL_ACTIVE && result.hMod == nullptr) {
            std::cout << "[-] Shellcode thread exited unexpectedly\n";
            break;
        }
        Sleep(10);
        waitCount++;
    }
    CloseHandle(hThread);

    if (result.hMod == (HINSTANCE)0x404040) {
        std::cout << "[-] Shellcode error: bad mapping pointer\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }

    if (result.hMod == (HINSTANCE)0x505050) {
        std::cout << "[!] SEH support failed (non-critical)\n";
    }

    if (result.hMod == nullptr) {
        std::cout << "[-] Timeout waiting for shellcode result\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }

    // ═══ Cleanup ═══

    // Erase PE header
    BYTE emptyBuf[0x1000] = {};
    WriteProcessMemory(hProc, pTargetBase, emptyBuf, 0x1000, nullptr);
    std::cout << "[+] PE headers erased\n";

    // Clear .rsrc, .reloc, .pdata
    pSection = IMAGE_FIRST_SECTION(pNtHeaders);
    for (UINT i = 0; i < pFileHeader->NumberOfSections; i++, pSection++) {
        if (pSection->Misc.VirtualSize) {
            const char* name = (const char*)pSection->Name;
            if (strcmp(name, ".pdata") == 0 || strcmp(name, ".rsrc") == 0 ||
                strcmp(name, ".reloc") == 0) {
                SIZE_T clearSize = min((SIZE_T)pSection->Misc.VirtualSize, (SIZE_T)0x1000);
                WriteProcessMemory(hProc, pTargetBase + pSection->VirtualAddress,
                    emptyBuf, clearSize, nullptr);
            }
        }
    }
    std::cout << "[+] Unneeded sections cleared\n";

    // Adjust protections
    pSection = IMAGE_FIRST_SECTION(pNtHeaders);
    for (UINT i = 0; i < pFileHeader->NumberOfSections; i++, pSection++) {
        if (pSection->Misc.VirtualSize) {
            DWORD prot = PAGE_READONLY;
            if (pSection->Characteristics & IMAGE_SCN_MEM_WRITE) prot = PAGE_READWRITE;
            else if (pSection->Characteristics & IMAGE_SCN_MEM_EXECUTE) prot = PAGE_EXECUTE_READ;
            DWORD old;
            VirtualProtectEx(hProc, pTargetBase + pSection->VirtualAddress,
                pSection->Misc.VirtualSize, prot, &old);
        }
    }
    std::cout << "[+] Protections adjusted\n";

    // Clear shellcode
    WriteProcessMemory(hProc, pShellcode, emptyBuf, shellcodeSize, nullptr);
    VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
    std::cout << "[+] Shellcode wiped\n";

    return true;
}

// ═══════════════════════════════════════════
// Shellcode
// ═══════════════════════════════════════════
#pragma runtime_checks("", off)
#pragma optimize("", off)
#pragma code_seg(".shell")

void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData) {
    if (!pData) { pData->hMod = (HINSTANCE)0x404040; return; }

    BYTE* pBase = pData->pbase;
    auto* pOpt = &((IMAGE_NT_HEADERS*)(pBase +
        ((IMAGE_DOS_HEADER*)(uintptr_t)pBase)->e_lfanew))->OptionalHeader;

    auto _LoadLibraryA = pData->pLoadLibraryA;
    auto _GetProcAddress = pData->pGetProcAddress;
    auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
    auto _DllMain = (f_DllEntry)(pBase + pOpt->AddressOfEntryPoint);

    // Relocations
    BYTE* delta = pBase - pOpt->ImageBase;
    if (delta) {
        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            auto* reloc = (IMAGE_BASE_RELOCATION*)(pBase +
                pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            auto* relocEnd = (IMAGE_BASE_RELOCATION*)((uintptr_t)reloc +
                pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);

            while (reloc < relocEnd && reloc->SizeOfBlock) {
                UINT count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD* info = (WORD*)(reloc + 1);
                for (UINT i = 0; i < count; i++, info++) {
                    if (RELOC_FLAG(*info)) {
                        UINT_PTR* patch = (UINT_PTR*)(pBase + reloc->VirtualAddress + (*info & 0xFFF));
                        *patch += (UINT_PTR)delta;
                    }
                }
                reloc = (IMAGE_BASE_RELOCATION*)((BYTE*)reloc + reloc->SizeOfBlock);
            }
        }
    }

    // Imports
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* importDesc = (IMAGE_IMPORT_DESCRIPTOR*)(pBase +
            pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (importDesc->Name) {
            char* modName = (char*)(pBase + importDesc->Name);
            HINSTANCE hDll = _LoadLibraryA(modName);

            ULONG_PTR* thunkRef = (ULONG_PTR*)(pBase + importDesc->OriginalFirstThunk);
            ULONG_PTR* funcRef = (ULONG_PTR*)(pBase + importDesc->FirstThunk);
            if (!importDesc->OriginalFirstThunk) thunkRef = funcRef;

            for (; *thunkRef; ++thunkRef, ++funcRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*thunkRef)) {
                    *funcRef = (ULONG_PTR)_GetProcAddress(hDll, (char*)(*thunkRef & 0xFFFF));
                } else {
                    auto* importByName = (IMAGE_IMPORT_BY_NAME*)(pBase + *thunkRef);
                    *funcRef = (ULONG_PTR)_GetProcAddress(hDll, importByName->Name);
                }
            }
            ++importDesc;
        }
    }

    // TLS
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        auto* tls = (IMAGE_TLS_DIRECTORY*)(pBase +
            pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        auto* cb = (PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;
        for (; cb && *cb; ++cb)
            (*cb)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    // SEH
    bool sehFailed = false;
#ifdef _WIN64
    if (pData->SEHSupport) {
        auto& excep = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excep.Size) {
            if (!_RtlAddFunctionTable(
                (IMAGE_RUNTIME_FUNCTION_ENTRY*)(pBase + excep.VirtualAddress),
                excep.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY), (DWORD64)pBase)) {
                sehFailed = true;
            }
        }
    }
#endif

    _DllMain((HINSTANCE)pBase, pData->fdwReasonParam, pData->reservedParam);
    pData->hMod = sehFailed ? (HINSTANCE)0x505050 : (HINSTANCE)pBase;
}

void __stdcall ShellcodeEnd() {} // marker for size calculation

#pragma code_seg()
#pragma runtime_checks("", restore)
#pragma optimize("", on)

// ═══════════════════════════════════════════
// Main
// ═══════════════════════════════════════════
int main(int argc, char* argv[]) {
    SetConsoleTitleA("Nyx Injector v1.1");
    std::cout << "========================================\n";
    std::cout << "  Nyx Injector v1.1\n";
    std::cout << "  Handle Hijack + Manual Map\n";
    std::cout << "========================================\n\n";

    if (!IsAdmin()) {
        std::cout << "[!] WARNING: Not running as Admin. Injection may fail.\n";
        std::cout << "[!] Right-click -> Run as Administrator for best results.\n\n";
    }

    std::string dllPath;
    std::string processName = "cs2.exe";

    if (argc >= 2) {
        dllPath = argv[1];
        if (argc >= 3) processName = argv[2];
    } else {
        std::cout << "DLL path: ";
        std::getline(std::cin, dllPath);
        if (dllPath.empty()) {
            std::cout << "[-] No DLL specified\n";
            system("pause");
            return 1;
        }
        std::cout << "Process [cs2.exe]: ";
        std::string input;
        std::getline(std::cin, input);
        if (!input.empty()) processName = input;
    }

    // Strip quotes
    while (!dllPath.empty() && (dllPath.front() == '"' || dllPath.front() == ' '))
        dllPath.erase(dllPath.begin());
    while (!dllPath.empty() && (dllPath.back() == '"' || dllPath.back() == ' '))
        dllPath.pop_back();

    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        std::cout << "[-] Cannot open: " << dllPath << "\n";
        system("pause");
        return 1;
    }

    SIZE_T fileSize = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<BYTE> fileData(fileSize);
    file.read((char*)fileData.data(), fileSize);
    file.close();

    std::cout << "[*] DLL: " << dllPath << " (" << fileSize << " bytes)\n";

    std::cout << "[*] Waiting for game...\n";
    DWORD pid = 0;
    if (_stricmp(processName.c_str(), "cs2.exe") == 0 ||
        _stricmp(processName.c_str(), "cs2") == 0) {
        pid = WaitForGameProcess(60);
    } else {
        auto start = GetTickCount64();
        while (!pid && GetTickCount64() - start < 60000) {
            pid = FindProcess(processName.c_str());
            if (!pid) Sleep(200);
        }
    }

    if (!pid) {
        std::cout << "[-] Process not found (60s timeout)\n";
        system("pause");
        return 1;
    }
    std::cout << "[+] Found PID: " << pid << "\n";

    std::cout << "[*] Hijacking handle...\n";
    HANDLE hProc = HijackProcessHandle(pid);
    if (!hProc) {
        std::cout << "[*] Hijack failed, direct open...\n";
        hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    }
    if (!hProc) {
        std::cout << "[-] Cannot open process. Run as Admin.\n";
        system("pause");
        return 1;
    }
    std::cout << "[+] Handle OK\n";

    std::cout << "[*] Injecting...\n\n";
    bool success = ManualMap(hProc, fileData.data(), fileSize);

    std::cout << "\n";
    if (success)
        std::cout << "[+] SUCCESS. DLL injected.\n";
    else
        std::cout << "[-] FAILED.\n";

    CloseHandle(hProc);
    std::cout << "\n";
    system("pause");
    return success ? 0 : 1;
}
