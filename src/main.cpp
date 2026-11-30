#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <cstring>

#pragma comment(lib, "ntdll.lib")

#define SeDebugPriv 20
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define ProcessHandleType 0x7
#define SystemHandleInformation 16

typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PVOID ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID {
    PVOID UniqueProcess;
    PVOID UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    ULONG ProcessId;
    BYTE ObjectTypeNumber;
    BYTE Flags;
    USHORT Handle;
    PVOID Object;
    ACCESS_MASK GrantedAccess;
} SYSTEM_HANDLE, *PSYSTEM_HANDLE;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG HandleCount;
    SYSTEM_HANDLE Handles[1];
} SYSTEM_HANDLE_INFORMATION, *PSYSTEM_HANDLE_INFORMATION;

typedef NTSTATUS(NTAPI* _NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS(NTAPI* _RtlAdjustPrivilege)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
typedef NTSTATUS(NTAPI* _NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* _NtOpenProcess)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

typedef HMODULE(WINAPI* f_LoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI* f_GetProcAddress)(HMODULE, LPCSTR);
typedef BOOL(WINAPI* f_RtlAddFunctionTable)(PVOID, DWORD, DWORD64);
typedef BOOL(WINAPI* f_DllEntry)(HINSTANCE, DWORD, LPVOID);

struct MANUAL_MAPPING_DATA {
    f_LoadLibraryA pLoadLibraryA;
    f_GetProcAddress pGetProcAddress;
    f_RtlAddFunctionTable pRtlAddFunctionTable;
    HINSTANCE hMod;
    BYTE* pbase;
    DWORD fdwReasonParam;
    LPVOID reservedParam;
    BOOL SEHSupport;
};

#define RELOC_FLAG(x) ((x >> 12) == IMAGE_REL_BASED_DIR64)

void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData);
void __stdcall ShellcodeEnd();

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
// FIXED Handle Hijacking
// ═══════════════════════════════════════════
HANDLE HijackProcessHandle(DWORD targetPid) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return nullptr;

    auto NtQuerySystemInformation = (_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    auto NtDuplicateObject = (_NtDuplicateObject)GetProcAddress(ntdll, "NtDuplicateObject");
    auto RtlAdjustPrivilege = (_RtlAdjustPrivilege)GetProcAddress(ntdll, "RtlAdjustPrivilege");
    if (!NtQuerySystemInformation || !NtDuplicateObject || !RtlAdjustPrivilege) return nullptr;

    BOOLEAN enabled = FALSE;
    RtlAdjustPrivilege(SeDebugPriv, TRUE, FALSE, &enabled);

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
        if (bufferSize > 0x10000000) return nullptr;
    }

    HANDLE hTarget = nullptr;
    ACCESS_MASK needed = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                         PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;

    for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
        SYSTEM_HANDLE& h = handleInfo->Handles[i];

        // FIXED: skip handles OWNED BY target, we want handles TO target from others
        if (h.ProcessId == targetPid) continue;
        if (h.ProcessId == GetCurrentProcessId()) continue;
        if (h.ObjectTypeNumber != ProcessHandleType) continue;
        if ((h.GrantedAccess & needed) != needed) continue;

        HANDLE hOwner = OpenProcess(PROCESS_DUP_HANDLE, FALSE, h.ProcessId);
        if (!hOwner) continue;

        // duplicate with query rights first to verify
        HANDLE hDup = nullptr;
        NTSTATUS status = NtDuplicateObject(hOwner, (HANDLE)h.Handle,
            GetCurrentProcess(), &hDup, PROCESS_QUERY_INFORMATION, 0, 0);

        if (NT_SUCCESS(status) && hDup) {
            DWORD dupPid = GetProcessId(hDup);
            if (dupPid == targetPid) {
                // verified! now get full access
                HANDLE hFull = nullptr;
                NTSTATUS s2 = NtDuplicateObject(hOwner, (HANDLE)h.Handle,
                    GetCurrentProcess(), &hFull, PROCESS_ALL_ACCESS, 0, 0);
                CloseHandle(hDup);
                if (NT_SUCCESS(s2) && hFull) {
                    hTarget = hFull;
                    CloseHandle(hOwner);
                    break;
                }
                // if full access failed, try with needed rights
                HANDLE hNeeded = nullptr;
                NTSTATUS s3 = NtDuplicateObject(hOwner, (HANDLE)h.Handle,
                    GetCurrentProcess(), &hNeeded, needed, 0, 0);
                if (NT_SUCCESS(s3) && hNeeded) {
                    hTarget = hNeeded;
                    CloseHandle(hOwner);
                    break;
                }
            } else {
                CloseHandle(hDup);
            }
        }
        CloseHandle(hOwner);
    }

    free(handleInfo);

    // fallback
    if (!hTarget) {
        auto NtOpenProcess = (_NtOpenProcess)GetProcAddress(ntdll, "NtOpenProcess");
        if (NtOpenProcess) {
            CLIENT_ID cid{};
            cid.UniqueProcess = (PVOID)(ULONG_PTR)targetPid;
            OBJECT_ATTRIBUTES oa{};
            oa.Length = sizeof(oa);
            NTSTATUS status = NtOpenProcess(&hTarget, PROCESS_ALL_ACCESS, &oa, &cid);
            if (!NT_SUCCESS(status)) hTarget = nullptr;
        }
    }
    if (!hTarget) hTarget = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPid);
    return hTarget;
}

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

DWORD WaitForGame(int timeoutSec = 60) {
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < (ULONGLONG)timeoutSec * 1000) {
        DWORD pid = FindProcess("cs2.exe");
        if (!pid) pid = FindProcess("cs2_shim.exe");
        if (pid) return pid;
        Sleep(200);
    }
    return 0;
}

bool ValidatePE(BYTE* data, SIZE_T size) {
    if (size < sizeof(IMAGE_DOS_HEADER)) return false;
    auto dos = (IMAGE_DOS_HEADER*)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((SIZE_T)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return false;
    auto nt = (IMAGE_NT_HEADERS*)(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) return false;
    if (nt->OptionalHeader.SizeOfImage == 0) return false;
    return true;
}

// ═══════════════════════════════════════════
// Manual Map — FIXED: no .pdata clearing
// ═══════════════════════════════════════════
bool ManualMap(HANDLE hProc, BYTE* pSrcData, SIZE_T fileSize) {
    if (!ValidatePE(pSrcData, fileSize)) {
        std::cout << "[-] Invalid PE file\n";
        return false;
    }

    auto nt = (IMAGE_NT_HEADERS*)(pSrcData + ((IMAGE_DOS_HEADER*)pSrcData)->e_lfanew);
    auto opt = &nt->OptionalHeader;
    auto fh = &nt->FileHeader;

    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, nullptr, opt->SizeOfImage,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pTargetBase) {
        std::cout << "[-] VirtualAllocEx failed: " << GetLastError() << "\n";
        return false;
    }

    DWORD oldp;
    VirtualProtectEx(hProc, pTargetBase, opt->SizeOfImage, PAGE_EXECUTE_READWRITE, &oldp);

    MANUAL_MAPPING_DATA data{};
    data.pLoadLibraryA = (f_LoadLibraryA)LoadLibraryA;
    data.pGetProcAddress = (f_GetProcAddress)GetProcAddress;
    data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)RtlAddFunctionTable;
    data.pbase = pTargetBase;
    data.fdwReasonParam = DLL_PROCESS_ATTACH;
    data.reservedParam = nullptr;
    data.SEHSupport = TRUE;

    // FIXED: use SizeOfHeaders instead of hardcoded 0x1000
    DWORD headerSize = opt->SizeOfHeaders;
    if (headerSize > fileSize) headerSize = (DWORD)fileSize;
    if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, headerSize, nullptr)) {
        std::cout << "[-] Write header failed\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }

    auto sec = IMAGE_FIRST_SECTION(nt);
    for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {
        if (sec->SizeOfRawData) {
            // FIXED: bounds check
            if ((SIZE_T)sec->PointerToRawData + sec->SizeOfRawData > fileSize) {
                std::cout << "[-] Section " << i << " out of bounds\n";
                VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
                return false;
            }
            if (!WriteProcessMemory(hProc, pTargetBase + sec->VirtualAddress,
                pSrcData + sec->PointerToRawData, sec->SizeOfRawData, nullptr)) {
                std::cout << "[-] Write section " << i << " failed\n";
                VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
                return false;
            }
        }
    }

    BYTE* mappingData = (BYTE*)VirtualAllocEx(hProc, nullptr, sizeof(MANUAL_MAPPING_DATA),
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mappingData) {
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }
    WriteProcessMemory(hProc, mappingData, &data, sizeof(data), nullptr);

    SIZE_T shellSize = (SIZE_T)((BYTE*)ShellcodeEnd - (BYTE*)Shellcode);
    if (shellSize == 0 || shellSize > 0x2000) shellSize = 0x1000;

    void* pShell = VirtualAllocEx(hProc, nullptr, shellSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pShell) {
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        return false;
    }
    WriteProcessMemory(hProc, pShell, (void*)Shellcode, shellSize, nullptr);

    std::cout << "[*] Base: 0x" << std::hex << (uintptr_t)pTargetBase << std::dec << "\n";

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
        (LPTHREAD_START_ROUTINE)pShell, mappingData, 0, nullptr);
    if (!hThread) {
        DWORD err = GetLastError();
        std::cout << "[-] CreateRemoteThread failed: " << err << "\n";
        if (err == 5) std::cout << "    Run as Administrator!\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);
        return false;
    }

    MANUAL_MAPPING_DATA result{};
    for (int w = 0; w < 1000; w++) {
        ReadProcessMemory(hProc, mappingData, &result, sizeof(result), nullptr);
        if (result.hMod) break;
        DWORD ec = 0;
        GetExitCodeThread(hThread, &ec);
        if (ec != STILL_ACTIVE && !result.hMod) break;
        Sleep(10);
    }
    CloseHandle(hThread);

    if (result.hMod == (HINSTANCE)0x404040 || !result.hMod) {
        std::cout << "[-] Shellcode failed or timeout\n";
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);
        return false;
    }
    if (result.hMod == (HINSTANCE)0x505050)
        std::cout << "[!] SEH support failed (non-critical)\n";

    // ═══ Cleanup ═══
    std::vector<BYTE> empty(0x1000, 0);
    WriteProcessMemory(hProc, pTargetBase, empty.data(), 0x1000, nullptr);
    std::cout << "[+] Headers erased\n";

    // FIXED: do NOT clear .pdata — breaks SEH!
    sec = IMAGE_FIRST_SECTION(nt);
    for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {
        if (sec->Misc.VirtualSize) {
            const char* name = (const char*)sec->Name;
            if (strcmp(name, ".rsrc") == 0 || strcmp(name, ".reloc") == 0) {
                SIZE_T clearSz = min((SIZE_T)sec->Misc.VirtualSize, (SIZE_T)0x1000);
                WriteProcessMemory(hProc, pTargetBase + sec->VirtualAddress, empty.data(), clearSz, nullptr);
            }
        }
    }
    std::cout << "[+] .rsrc/.reloc cleared (.pdata KEPT for SEH)\n";

    sec = IMAGE_FIRST_SECTION(nt);
    for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {
        if (sec->Misc.VirtualSize) {
            DWORD prot = PAGE_READONLY;
            if (sec->Characteristics & IMAGE_SCN_MEM_WRITE) prot = PAGE_READWRITE;
            else if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) prot = PAGE_EXECUTE_READ;
            DWORD old;
            VirtualProtectEx(hProc, pTargetBase + sec->VirtualAddress, sec->Misc.VirtualSize, prot, &old);
        }
    }
    std::cout << "[+] Protections set\n";

    WriteProcessMemory(hProc, pShell, empty.data(), min(shellSize, (SIZE_T)0x1000), nullptr);
    VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);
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
    auto* pOpt = &((IMAGE_NT_HEADERS*)(pBase + ((IMAGE_DOS_HEADER*)(uintptr_t)pBase)->e_lfanew))->OptionalHeader;

    auto _LoadLibraryA = pData->pLoadLibraryA;
    auto _GetProcAddress = pData->pGetProcAddress;
    auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
    auto _DllMain = (f_DllEntry)(pBase + pOpt->AddressOfEntryPoint);

    BYTE* delta = pBase - pOpt->ImageBase;
    if (delta) {
        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            auto* reloc = (IMAGE_BASE_RELOCATION*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            auto* relocEnd = (IMAGE_BASE_RELOCATION*)((uintptr_t)reloc + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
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

    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (imp->Name) {
            char* mod = (char*)(pBase + imp->Name);
            HINSTANCE hDll = _LoadLibraryA(mod);
            ULONG_PTR* thunk = (ULONG_PTR*)(pBase + imp->OriginalFirstThunk);
            ULONG_PTR* func = (ULONG_PTR*)(pBase + imp->FirstThunk);
            if (!imp->OriginalFirstThunk) thunk = func;
            for (; *thunk; ++thunk, ++func) {
                if (IMAGE_SNAP_BY_ORDINAL(*thunk))
                    *func = (ULONG_PTR)_GetProcAddress(hDll, (char*)(*thunk & 0xFFFF));
                else {
                    auto* ibn = (IMAGE_IMPORT_BY_NAME*)(pBase + *thunk);
                    *func = (ULONG_PTR)_GetProcAddress(hDll, ibn->Name);
                }
            }
            ++imp;
        }
    }

    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        auto* tls = (IMAGE_TLS_DIRECTORY*)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        auto* cb = (PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;
        for (; cb && *cb; ++cb) (*cb)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    bool sehFailed = false;
#ifdef _WIN64
    if (pData->SEHSupport) {
        auto& ex = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (ex.Size) {
            if (!_RtlAddFunctionTable((IMAGE_RUNTIME_FUNCTION_ENTRY*)(pBase + ex.VirtualAddress),
                ex.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY), (DWORD64)pBase))
                sehFailed = true;
        }
    }
#endif

    _DllMain((HINSTANCE)pBase, pData->fdwReasonParam, pData->reservedParam);
    pData->hMod = sehFailed ? (HINSTANCE)0x505050 : (HINSTANCE)pBase;
}

void __stdcall ShellcodeEnd() {}

#pragma code_seg()
#pragma runtime_checks("", restore)
#pragma optimize("", on)

// ═══════════════════════════════════════════
// Main
// ═══════════════════════════════════════════
int main(int argc, char* argv[]) {
    SetConsoleTitleA("Nyx Injector v1.2");
    std::cout << "========================================\n";
    std::cout << "  Nyx Injector v1.2 (FIXED)\n";
    std::cout << "  Handle Hijack + Manual Map\n";
    std::cout << "========================================\n\n";

    if (!IsAdmin())
        std::cout << "[!] Not admin. Run as Administrator for best results.\n\n";

    std::string dllPath, procName = "cs2.exe";
    if (argc >= 2) {
        dllPath = argv[1];
        if (argc >= 3) procName = argv[2];
    } else {
        std::cout << "DLL path: ";
        std::getline(std::cin, dllPath);
        if (dllPath.empty()) { std::cout << "[-] No DLL\n"; system("pause"); return 1; }
        std::cout << "Process [cs2.exe]: ";
        std::string in;
        std::getline(std::cin, in);
        if (!in.empty()) procName = in;
    }

    while (!dllPath.empty() && (dllPath.front() == '"' || dllPath.front() == ' ')) dllPath.erase(dllPath.begin());
    while (!dllPath.empty() && (dllPath.back() == '"' || dllPath.back() == ' ')) dllPath.pop_back();

    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) { std::cout << "[-] Cannot open: " << dllPath << "\n"; system("pause"); return 1; }
    SIZE_T fileSize = (SIZE_T)file.tellg();
    file.seekg(0);
    std::vector<BYTE> fileData(fileSize);
    file.read((char*)fileData.data(), fileSize);
    file.close();

    std::cout << "[*] DLL: " << dllPath << " (" << fileSize << " bytes)\n";
    std::cout << "[*] Waiting for " << procName << "...\n";

    DWORD pid = 0;
    if (_stricmp(procName.c_str(), "cs2.exe") == 0 || _stricmp(procName.c_str(), "cs2") == 0)
        pid = WaitForGame(60);
    else {
        ULONGLONG start = GetTickCount64();
        while (!pid && GetTickCount64() - start < 60000) {
            pid = FindProcess(procName.c_str());
            if (!pid) Sleep(200);
        }
    }
    if (!pid) { std::cout << "[-] Process not found\n"; system("pause"); return 1; }
    std::cout << "[+] PID: " << pid << "\n";

    std::cout << "[*] Acquiring handle...\n";
    HANDLE hProc = HijackProcessHandle(pid);
    if (!hProc) { std::cout << "[-] Cannot open process\n"; system("pause"); return 1; }
    std::cout << "[+] Handle OK\n";

    std::cout << "[*] Injecting...\n\n";
    bool ok = ManualMap(hProc, fileData.data(), fileSize);
    std::cout << "\n" << (ok ? "[+] SUCCESS\n" : "[-] FAILED\n");

    CloseHandle(hProc);
    system("pause");
    return ok ? 0 : 1;
}
