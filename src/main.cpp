#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>
#include <string>
#include <fstream>

#pragma comment(lib, "ntdll.lib")

// ═══════════════════════════════════════════
// NT structures
// ═══════════════════════════════════════════
#define SeDebugPriv 20
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define ProcessHandleType 0x7
#define SystemHandleInformation 16

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    PVOID           ObjectName;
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
typedef BOOLEAN(WINAPI* f_RtlAddFunctionTable)(PVOID, DWORD, DWORD64);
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
// Handle Hijacking — ИСПРАВЛЕНО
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

        ULONG retLen = 0;
        NTSTATUS status = NtQuerySystemInformation(
            SystemHandleInformation, handleInfo, bufferSize, &retLen);
        if (NT_SUCCESS(status)) break;

        free(handleInfo);
        handleInfo = nullptr;
        bufferSize = (retLen > bufferSize) ? retLen * 2 : bufferSize * 2;
        if (bufferSize > 0x10000000) return nullptr;
    }

    HANDLE hTarget = nullptr;
    ULONG scanned = 0, candidates = 0;

    for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
        SYSTEM_HANDLE& h = handleInfo->Handles[i];

        // FIX: пропускаем хендлы самого целевого процесса,
        // нам нужны хендлы НА него из ДРУГИХ процессов
        if (h.ProcessId == targetPid) continue;
        if (h.ProcessId == GetCurrentProcessId()) continue;
        if (h.ObjectTypeNumber != ProcessHandleType) continue;

        scanned++;

        // нужны минимальные права для дублирования
        if (!(h.GrantedAccess & PROCESS_DUP_HANDLE) &&
            !(h.GrantedAccess & PROCESS_QUERY_INFORMATION)) continue;

        HANDLE hOwner = OpenProcess(PROCESS_DUP_HANDLE, FALSE, h.ProcessId);
        if (!hOwner) continue;

        // сначала дублируем с минимальными правами чтобы проверить PID
        HANDLE hProbe = nullptr;
        NTSTATUS status = NtDuplicateObject(
            hOwner, (HANDLE)(uintptr_t)h.Handle,
            GetCurrentProcess(), &hProbe,
            PROCESS_QUERY_LIMITED_INFORMATION, 0, 0);

        if (!NT_SUCCESS(status) || !hProbe) {
            CloseHandle(hOwner);
            continue;
        }

        DWORD probePid = GetProcessId(hProbe);
        CloseHandle(hProbe);

        if (probePid != targetPid) {
            CloseHandle(hOwner);
            continue;
        }

        candidates++;

        // это хендл на наш процесс — дублируем с полными правами
        HANDLE hFull = nullptr;
        status = NtDuplicateObject(
            hOwner, (HANDLE)(uintptr_t)h.Handle,
            GetCurrentProcess(), &hFull,
            PROCESS_ALL_ACCESS, 0, 0);

        if (NT_SUCCESS(status) && hFull) {
            CloseHandle(hOwner);
            hTarget = hFull;
            std::cout << "[+] Hijacked handle from PID " << h.ProcessId << "\n";
            break;
        }

        // fallback: пробуем с конкретными правами
        ACCESS_MASK need = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                           PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;
        status = NtDuplicateObject(
            hOwner, (HANDLE)(uintptr_t)h.Handle,
            GetCurrentProcess(), &hFull, need, 0, 0);

        CloseHandle(hOwner);

        if (NT_SUCCESS(status) && hFull) {
            hTarget = hFull;
            std::cout << "[+] Hijacked handle (limited) from PID " << h.ProcessId << "\n";
            break;
        }
    }

    std::cout << "[*] Scanned " << scanned << " process handles, "
              << candidates << " matched target\n";

    free(handleInfo);

    // Fallback: NtOpenProcess
    if (!hTarget) {
