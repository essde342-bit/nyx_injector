#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <thread>
#include <chrono>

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
    HANDLE SourceProcessHandle,
    HANDLE SourceHandle,
    HANDLE TargetProcessHandle,
    PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess,
    ULONG Attributes,
    ULONG Options
);

typedef NTSTATUS(NTAPI* _RtlAdjustPrivilege)(
    ULONG Privilege,
    BOOLEAN Enable,
    BOOLEAN CurrentThread,
    PBOOLEAN Enabled
);

typedef NTSTATUS(NTAPI* _NtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* _NtOpenProcess)(
    PHANDLE            ProcessHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PCLIENT_ID         ClientId
);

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

// ═══════════════════════════════════════════
// Shellcode — runs inside target process
// ═══════════════════════════════════════════
void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData);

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

    // Enable SeDebugPrivilege
    BOOLEAN enabled = FALSE;
    RtlAdjustPrivilege(SeDebugPriv, TRUE, FALSE, &enabled);

    // Query system handles
    ULONG bufferSize = 0x10000;
    PSYSTEM_HANDLE_INFORMATION handleInfo = nullptr;

    while (true) {
        handleInfo = (PSYSTEM_HANDLE_INFORMATION)malloc(bufferSize);
        if (!handleInfo) return nullptr;

        NTSTATUS status = NtQuerySystemInformation(SystemHandleInformation, handleInfo, bufferSize, &bufferSize);
        if (NT_SUCCESS(status)) break;

        free(handleInfo);
        handleInfo = nullptr;
        bufferSize *= 2;

        if (bufferSize > 0x10000000) return nullptr; // 256MB limit
    }

    HANDLE hTarget = nullptr;

    for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
        SYSTEM_HANDLE& handle = handleInfo->Handles[i];

        if (handle.ProcessId != targetPid) continue;
        if (handle.ObjectTypeNumber != ProcessHandleType) continue;

        // Skip handles with insufficient access
        ACCESS_MASK needed = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                             PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;
        if ((handle.GrantedAccess & needed) != needed) continue;

        // Open the process that owns the handle
        HANDLE hOwnerProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, handle.ProcessId);
        if (!hOwnerProcess) continue;

        // Duplicate the handle into our process
        HANDLE hDuplicated = nullptr;
        NTSTATUS status = NtDuplicateObject(
            hOwnerProcess,
            (HANDLE)handle.Handle,
            GetCurrentProcess(),
            &hDuplicated,
            PROCESS_ALL_ACCESS,
            0,
            0
        );

        CloseHandle(hOwnerProcess);

        if (NT_SUCCESS(status) && hDuplicated) {
            hTarget = hDuplicated;
            break;
        }
    }

    if (handleInfo) free(handleInfo);

    // Fallback: direct NtOpenProcess if hijacking failed
    if (!hTarget) {
        auto NtOpenProcess = (_NtOpenProcess)GetProcAddress(ntdll, "NtOpenProcess");
        if (NtOpenProcess) {
            CLIENT_ID cid{ (PVOID)targetPid, nullptr };
            OBJECT_ATTRIBUTES oa{};
            oa.Length = sizeof(oa);

            NTSTATUS status = NtOpenProcess(&hTarget, PROCESS_ALL_ACCESS, &oa, &cid);
            if (!NT_SUCCESS(status)) hTarget = nullptr;
        }
    }

    return hTarget;
}

// ═══════════════════════════════════════════
// Find process by name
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

// ═══════════════════════════════════════════
// Wait for process
// ═══════════════════════════════════════════
DWORD WaitForProcess(const char* name, int timeoutSec = 30) {
    auto start = std::chrono::steady_clock::now();
    while (true) {
        DWORD pid = FindProcess(name);
        if (pid) return pid;

        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed >= timeoutSec) return 0;

        Sleep(200);
    }
}

// ═══════════════════════════════════════════
// PE Validation
// ═══════════════════════════════════════════
bool ValidatePE(BYTE* data, SIZE_T size) {
    if (size < sizeof(IMAGE_DOS_HEADER)) return false;

    auto dosHeader = (IMAGE_DOS_HEADER*)data;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return false; // MZ

    if (dosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return false;

    auto ntHeaders = (IMAGE_NT_HEADERS*)(data + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return false; // PE

#ifdef _WIN64
    if (ntHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
#else
    if (ntHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_I386) return false;
#endif

    if (!(ntHeaders->FileHeader.Characteristics & IMAGE_FILE_DLL)) return false;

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

    auto pOldNtHeader = (IMAGE_NT_HEADERS*)(pSrcData + ((IMAGE_DOS_HEADER*)pSrcData)->e_lfanew);
    auto pOldOptHeader = &pOldNtHeader->OptionalHeader;
    auto pOldFileHeader = &pOldNtHeader->FileHeader;

    // Allocate memory in target
    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, nullptr,
        pOldOptHeader->SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pTargetBase) {
        std::cout << "[-] VirtualAllocEx failed: " << GetLastError() << "\n";
        return false;
    }

    DWORD oldp = 0;
    VirtualProtectEx(hProc, pTargetBase, pOldOptHeader->SizeOfImage, PAGE_EXECUTE_READWRITE, &oldp);

    MANUAL_MAPPING_DATA data{};
    data.pLoadLibraryA = (f_LoadLibraryA)LoadLibraryA;
    data.pGetProcAddress = (f_GetProcAddress)GetProcAddress;
    data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)RtlAddFunctionTable;
    data.pbase = pTargetBase;
    data.fdwReasonParam = DLL_PROCESS_ATTACH;
    data.reservedParam = nullptr;
    data.SEHSupport = TRUE;

    // Write PE header
    if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, 0x1000, nullptr)) {
        std::cout << "[-] Failed to write PE header\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }

    // Write sections
    auto pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i < pOldFileHeader->NumberOfSections; i++, pSectionHeader++) {
        if (pSectionHeader->SizeOfRawData) {
            if (!WriteProcessMemory(hProc,
                pTargetBase + pSectionHeader->VirtualAddress,
                pSrcData + pSectionHeader->PointerToRawData,
                pSectionHeader->SizeOfRawData, nullptr)) {
                std::cout << "[-] Failed to write section " << i << "\n";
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
    void* pShellcode = VirtualAllocEx(hProc, nullptr, 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pShellcode) {
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        return false;
    }
    WriteProcessMemory(hProc, pShellcode, (void*)Shellcode, 0x1000, nullptr);

    std::cout << "[*] Mapped at: 0x" << std::hex << (uintptr_t)pTargetBase << std::dec << "\n";

    // Execute shellcode
    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
        (LPTHREAD_START_ROUTINE)pShellcode, mappingData, 0, nullptr);
    if (!hThread) {
        std::cout << "[-] CreateRemoteThread failed: " << GetLastError() << "\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }

    // Wait for completion
    WaitForSingleObject(hThread, 10000);
    CloseHandle(hThread);

    // Check result
    MANUAL_MAPPING_DATA result{};
    ReadProcessMemory(hProc, mappingData, &result, sizeof(result), nullptr);

    if (result.hMod == (HINSTANCE)0x404040) {
        std::cout << "[-] Shellcode error: invalid mapping pointer\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }

    if (result.hMod == (HINSTANCE)0x505050) {
        std::cout << "[!] Warning: SEH exception support failed\n";
    }

    // ═══════════════════════════════════════════
    // Cleanup: erase headers, clear sections, fix protections
    // ═══════════════════════════════════════════

    // Erase PE header
    BYTE emptyBuf[0x1000] = {};
    WriteProcessMemory(hProc, pTargetBase, emptyBuf, 0x1000, nullptr);
    std::cout << "[+] PE headers erased\n";

    // Clear unneeded sections (.rsrc, .reloc, .pdata)
    pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i < pOldFileHeader->NumberOfSections; i++, pSectionHeader++) {
        if (pSectionHeader->Misc.VirtualSize) {
            const char* secName = (const char*)pSectionHeader->Name;
            if (strcmp(secName, ".pdata") == 0 ||
                strcmp(secName, ".rsrc") == 0 ||
                strcmp(secName, ".reloc") == 0) {
                WriteProcessMemory(hProc, pTargetBase + pSectionHeader->VirtualAddress,
                    emptyBuf, min(pSectionHeader->Misc.VirtualSize, (DWORD)0x1000), nullptr);
                std::cout << "[+] Section " << secName << " cleared\n";
            }
        }
    }

    // Adjust section protections
    pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i < pOldFileHeader->NumberOfSections; i++, pSectionHeader++) {
        if (pSectionHeader->Misc.VirtualSize) {
            DWORD newProt = PAGE_READONLY;
            if (pSectionHeader->Characteristics & IMAGE_SCN_MEM_WRITE)
                newProt = PAGE_READWRITE;
            else if (pSectionHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE)
                newProt = PAGE_EXECUTE_READ;

            DWORD oldProt;
            VirtualProtectEx(hProc, pTargetBase + pSectionHeader->VirtualAddress,
                pSectionHeader->Misc.VirtualSize, newProt, &oldProt);
        }
    }
    std::cout << "[+] Section protections adjusted\n";

    // Clear shellcode
    WriteProcessMemory(hProc, pShellcode, emptyBuf, 0x1000, nullptr);
    VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
    std::cout << "[+] Shellcode cleaned\n";

    return true;
}

// ═══════════════════════════════════════════
// Shellcode implementation
// ═══════════════════════════════════════════
#pragma runtime_checks("", off)
#pragma optimize("", off)
void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData) {
    if (!pData) {
        pData->hMod = (HINSTANCE)0x404040;
        return;
    }

    BYTE* pBase = pData->pbase;
    auto* pOpt = &((IMAGE_NT_HEADERS*)(pBase + ((IMAGE_DOS_HEADER*)(uintptr_t)pBase)->e_lfanew))->OptionalHeader;

    auto _LoadLibraryA = pData->pLoadLibraryA;
    auto _GetProcAddress = pData->pGetProcAddress;
    auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
    auto _DllMain = (f_DllEntry)(pBase + pOpt->AddressOfEntryPoint);

    // Relocations
    BYTE* LocationDelta = pBase - pOpt->ImageBase;
    if (LocationDelta) {
        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            auto* pRelocData = (IMAGE_BASE_RELOCATION*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            auto* pRelocEnd = (IMAGE_BASE_RELOCATION*)((uintptr_t)pRelocData + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);

            while (pRelocData < pRelocEnd && pRelocData->SizeOfBlock) {
                UINT numEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD* pRelativeInfo = (WORD*)(pRelocData + 1);

                for (UINT i = 0; i < numEntries; i++, pRelativeInfo++) {
                    if (RELOC_FLAG(*pRelativeInfo)) {
                        UINT_PTR* pPatch = (UINT_PTR*)(pBase + pRelocData->VirtualAddress + ((*pRelativeInfo) & 0xFFF));
                        *pPatch += (UINT_PTR)LocationDelta;
                    }
                }
                pRelocData = (IMAGE_BASE_RELOCATION*)((BYTE*)pRelocData + pRelocData->SizeOfBlock);
            }
        }
    }

    // Import resolution
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* pImportDescr = (IMAGE_IMPORT_DESCRIPTOR*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (pImportDescr->Name) {
            char* szMod = (char*)(pBase + pImportDescr->Name);
            HINSTANCE hDll = _LoadLibraryA(szMod);

            ULONG_PTR* pThunkRef = (ULONG_PTR*)(pBase + pImportDescr->OriginalFirstThunk);
            ULONG_PTR* pFuncRef = (ULONG_PTR*)(pBase + pImportDescr->FirstThunk);

            if (!pImportDescr->OriginalFirstThunk)
                pThunkRef = pFuncRef;

            for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, (char*)(*pThunkRef & 0xFFFF));
                } else {
                    auto* pImport = (IMAGE_IMPORT_BY_NAME*)(pBase + (*pThunkRef));
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
                }
            }
            ++pImportDescr;
        }
    }

    // TLS callbacks
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        auto* pTLS = (IMAGE_TLS_DIRECTORY*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        auto* pCallback = (PIMAGE_TLS_CALLBACK*)pTLS->AddressOfCallBacks;
        for (; pCallback && *pCallback; ++pCallback)
            (*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    // SEH / Exception support
    bool ExceptionSupportFailed = false;
#ifdef _WIN64
    if (pData->SEHSupport) {
        auto excep = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excep.Size) {
            if (!_RtlAddFunctionTable(
                (IMAGE_RUNTIME_FUNCTION_ENTRY*)(pBase + excep.VirtualAddress),
                excep.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY),
                (DWORD64)pBase)) {
                ExceptionSupportFailed = true;
            }
        }
    }
#endif

    // Call DllMain
    _DllMain((HINSTANCE)pBase, pData->fdwReasonParam, pData->reservedParam);

    pData->hMod = ExceptionSupportFailed ?
        (HINSTANCE)0x505050 : (HINSTANCE)pBase;
}
#pragma runtime_checks("", restore)
#pragma optimize("", on)

// ═══════════════════════════════════════════
// Main
// ═══════════════════════════════════════════
int main(int argc, char* argv[]) {
    SetConsoleTitleA("Nyx Injector v1.0");
    std::cout << "========================================\n";
    std::cout << "  Nyx Injector v1.0\n";
    std::cout << "  Handle Hijack + Manual Map\n";
    std::cout << "========================================\n\n";

    if (argc < 2) {
        std::cout << "Usage: nyx_injector.exe <dll_path> [process_name]\n";
        std::cout << "Example: nyx_injector.exe cheat.dll cs2.exe\n\n";
        std::cout << "Or drag & drop DLL onto this exe.\n";
        return 1;
    }

    std::string dllPath = argv[1];
    std::string processName = (argc >= 3) ? argv[2] : "cs2.exe";

    // Read DLL file
    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        std::cout << "[-] Cannot open DLL: " << dllPath << "\n";
        return 1;
    }

    SIZE_T fileSize = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<BYTE> fileData(fileSize);
    file.read((char*)fileData.data(), fileSize);
    file.close();

    std::cout << "[*] DLL loaded: " << dllPath << " (" << fileSize << " bytes)\n";

    // Wait for target process
    std::cout << "[*] Waiting for " << processName << "...\n";
    DWORD pid = WaitForProcess(processName.c_str(), 60);
    if (!pid) {
        std::cout << "[-] Process not found within timeout\n";
        return 1;
    }
    std::cout << "[+] Found " << processName << " (PID: " << pid << ")\n";

    // Hijack handle
    std::cout << "[*] Hijacking process handle...\n";
    HANDLE hProc = HijackProcessHandle(pid);
    if (!hProc) {
        std::cout << "[-] Failed to hijack handle, trying direct open...\n";
        hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!hProc) {
            std::cout << "[-] All access methods failed\n";
            return 1;
        }
    }
    std::cout << "[+] Handle acquired: 0x" << std::hex << (uintptr_t)hProc << std::dec << "\n";

    // Inject
    std::cout << "[*] Injecting...\n";
    bool success = ManualMap(hProc, fileData.data(), fileSize);

    if (success) {
        std::cout << "\n[+] INJECTION SUCCESSFUL\n";
    } else {
        std::cout << "\n[-] INJECTION FAILED\n";
    }

    CloseHandle(hProc);
    return success ? 0 : 1;
}
