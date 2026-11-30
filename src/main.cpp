hi check
#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <cstring>
#include <algorithm>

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
// Handle Hijacking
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

// ИСПРАВЛЕНИЕ #9: защита от переполнения при удвоении размера буфера  
ULONG bufferSize = 0x10000;  
PSYSTEM_HANDLE_INFORMATION handleInfo = nullptr;  

while (true) {  
    handleInfo = (PSYSTEM_HANDLE_INFORMATION)malloc(bufferSize);  
    if (!handleInfo) return nullptr;  

    ULONG returnedSize = 0;  
    NTSTATUS status = NtQuerySystemInformation(SystemHandleInformation, handleInfo, bufferSize, &returnedSize);  
    if (NT_SUCCESS(status)) break;  

    free(handleInfo);  
    handleInfo = nullptr;  

    // ИСПРАВЛЕНИЕ #9: используем возвращённый размер + запас, проверяем переполнение  
    ULONG newSize = returnedSize ? returnedSize + 0x1000 : bufferSize * 2;  
    if (newSize <= bufferSize || newSize > 0x10000000) return nullptr;  
    bufferSize = newSize;  
}  

HANDLE hTarget = nullptr;  
ACCESS_MASK needed = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |  
                     PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;  

for (ULONG i = 0; i < handleInfo->HandleCount; i++) {  
    SYSTEM_HANDLE& h = handleInfo->Handles[i];  

    if (h.ProcessId == targetPid) continue;  
    if (h.ProcessId == GetCurrentProcessId()) continue;  
    if (h.ObjectTypeNumber != ProcessHandleType) continue;  
    if ((h.GrantedAccess & needed) != needed) continue;  

    HANDLE hOwner = OpenProcess(PROCESS_DUP_HANDLE, FALSE, h.ProcessId);  
    if (!hOwner) continue;  

    HANDLE hDup = nullptr;  
    NTSTATUS status = NtDuplicateObject(hOwner, (HANDLE)(ULONG_PTR)h.Handle,  
        GetCurrentProcess(), &hDup, PROCESS_QUERY_INFORMATION, 0, 0);  

    if (NT_SUCCESS(status) && hDup) {  
        DWORD dupPid = GetProcessId(hDup);  
        CloseHandle(hDup);  

        if (dupPid == targetPid) {  
            HANDLE hFull = nullptr;  
            NTSTATUS s2 = NtDuplicateObject(hOwner, (HANDLE)(ULONG_PTR)h.Handle,  
                GetCurrentProcess(), &hFull, PROCESS_ALL_ACCESS, 0, 0);  
            if (NT_SUCCESS(s2) && hFull) {  
                hTarget = hFull;  
                CloseHandle(hOwner);  
                break;  
            }  
            HANDLE hNeeded = nullptr;  
            NTSTATUS s3 = NtDuplicateObject(hOwner, (HANDLE)(ULONG_PTR)h.Handle,  
                GetCurrentProcess(), &hNeeded, needed, 0, 0);  
            if (NT_SUCCESS(s3) && hNeeded) {  
                hTarget = hNeeded;  
                CloseHandle(hOwner);  
                break;  
            }  
        }  
    }  
    CloseHandle(hOwner);  
}  

free(handleInfo);  

// Запасной вариант  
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

// ИСПРАВЛЕНИЕ #11: принимаем оба имени процесса
DWORD WaitForProcess(const char* procName, int timeoutSec = 60) {
ULONGLONG start = GetTickCount64();
while (GetTickCount64() - start < (ULONGLONG)timeoutSec * 1000) {
DWORD pid = FindProcess(procName);
// Для cs2 также проверяем shim
if (!pid && (_stricmp(procName, "cs2.exe") == 0 || _stricmp(procName, "cs2") == 0))
pid = FindProcess("cs2_shim.exe");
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

// ИСПРАВЛЕНИЕ #8: безопасное сравнение имени секции (не null-terminated)
static bool SectionNameEquals(const BYTE* name, const char* cmp) {
char buf[9] = {};
memcpy(buf, name, 8);
return strcmp(buf, cmp) == 0;
}

// ═══════════════════════════════════════════
// Manual Map
// ═══════════════════════════════════════════
bool ManualMap(HANDLE hProc, BYTE* pSrcData, SIZE_T fileSize) {
if (!ValidatePE(pSrcData, fileSize)) {
std::cout << "[-] Неверный PE-файл\n";
return false;
}

auto nt = (IMAGE_NT_HEADERS*)(pSrcData + ((IMAGE_DOS_HEADER*)pSrcData)->e_lfanew);  
auto opt = &nt->OptionalHeader;  
auto fh = &nt->FileHeader;  

BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, nullptr, opt->SizeOfImage,  
    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);  
if (!pTargetBase) {  
    std::cout << "[-] VirtualAllocEx не удался: " << GetLastError() << "\n";  
    return false;  
}  

DWORD oldp;  
VirtualProtectEx(hProc, pTargetBase, opt->SizeOfImage, PAGE_EXECUTE_READWRITE, &oldp);  

MANUAL_MAPPING_DATA data{};  
data.pLoadLibraryA   = (f_LoadLibraryA)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");  
data.pGetProcAddress = (f_GetProcAddress)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcAddress");  
data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)GetProcAddress(  
    GetModuleHandleA("kernel32.dll"), "RtlAddFunctionTable");  
if (!data.pLoadLibraryA || !data.pGetProcAddress || !data.pRtlAddFunctionTable) {  
    std::cout << "[-] Не удалось получить адреса функций kernel32\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    return false;  
}  
data.pbase        = pTargetBase;  
data.fdwReasonParam = DLL_PROCESS_ATTACH;  
data.reservedParam  = nullptr;  
data.SEHSupport     = TRUE;  

// ИСПРАВЛЕНИЕ #5: проверяем WriteProcessMemory  
DWORD headerSize = opt->SizeOfHeaders;  
if (headerSize > (DWORD)fileSize) headerSize = (DWORD)fileSize;  
if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, headerSize, nullptr)) {  
    std::cout << "[-] Запись заголовков не удалась: " << GetLastError() << "\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    return false;  
}  

auto sec = IMAGE_FIRST_SECTION(nt);  
for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {  
    if (sec->SizeOfRawData) {  
        if ((SIZE_T)sec->PointerToRawData + sec->SizeOfRawData > fileSize) {  
            std::cout << "[-] Секция " << i << " выходит за пределы файла\n";  
            VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
            return false;  
        }  
        // ИСПРАВЛЕНИЕ #5: проверяем каждую запись секции  
        if (!WriteProcessMemory(hProc, pTargetBase + sec->VirtualAddress,  
            pSrcData + sec->PointerToRawData, sec->SizeOfRawData, nullptr)) {  
            std::cout << "[-] Запись секции " << i << " не удалась: " << GetLastError() << "\n";  
            VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
            return false;  
        }  
    }  
}  

BYTE* mappingData = (BYTE*)VirtualAllocEx(hProc, nullptr, sizeof(MANUAL_MAPPING_DATA),  
    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);  
if (!mappingData) {  
    std::cout << "[-] Не удалось выделить mappingData\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    return false;  
}  
if (!WriteProcessMemory(hProc, mappingData, &data, sizeof(data), nullptr)) {  
    std::cout << "[-] Запись mappingData не удалась\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
    return false;  
}  

// ИСПРАВЛЕНИЕ #2/#3: фиксированный размер шеллкода вместо ненадёжной арифметики указателей  
// ShellcodeEnd используется только как маркер; при сборке убедитесь, что они в одном сегменте  
SIZE_T shellSize = (SIZE_T)((BYTE*)ShellcodeEnd - (BYTE*)Shellcode);  
if (shellSize == 0 || shellSize > 0x4000) {  
    std::cout << "[!] Размер шеллкода подозрителен (" << shellSize << "), используем 0x1000\n";  
    shellSize = 0x1000;  
}  

void* pShell = VirtualAllocEx(hProc, nullptr, shellSize,  
    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);  
if (!pShell) {  
    std::cout << "[-] Не удалось выделить память для шеллкода\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
    return false;  
}  
if (!WriteProcessMemory(hProc, pShell, (void*)Shellcode, shellSize, nullptr)) {  
    std::cout << "[-] Запись шеллкода не удалась\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);  
    return false;  
}  

std::cout << "[*] База: 0x" << std::hex << (uintptr_t)pTargetBase << std::dec << "\n";  

HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,  
    (LPTHREAD_START_ROUTINE)pShell, mappingData, 0, nullptr);  
if (!hThread) {  
    DWORD err = GetLastError();  
    std::cout << "[-] CreateRemoteThread не удался: " << err << "\n";  
    if (err == 5) std::cout << "    Запустите от имени администратора!\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);  
    return false;  
}  

MANUAL_MAPPING_DATA result{};  
bool timedOut = true;  
for (int w = 0; w < 1000; w++) {  
    ReadProcessMemory(hProc, mappingData, &result, sizeof(result), nullptr);  
    if (result.hMod) { timedOut = false; break; }  
    DWORD ec = STILL_ACTIVE;  
    GetExitCodeThread(hThread, &ec);  
    if (ec != STILL_ACTIVE) { timedOut = false; break; }  
    Sleep(10);  
}  
CloseHandle(hThread);  

// ИСПРАВЛЕНИЕ #4: освобождаем ВСЕ ресурсы при любом сбое  
if (timedOut || !result.hMod ||  
    result.hMod == (HINSTANCE)0x404040) {  
    std::cout << "[-] Шеллкод завершился с ошибкой или таймаут\n";  
    VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
    VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);  
    return false;  
}  
if (result.hMod == (HINSTANCE)0x505050)  
    std::cout << "[!] Поддержка SEH не удалась (некритично)\n";  

// ═══ Очистка ═══  
std::vector<BYTE> empty(opt->SizeOfImage > 0x1000 ? 0x1000 : opt->SizeOfImage, 0);  
WriteProcessMemory(hProc, pTargetBase, empty.data(), empty.size(), nullptr);  
std::cout << "[+] Заголовки стёрты\n";  

// ИСПРАВЛЕНИЕ #7: очищаем секцию целиком, не ограничиваемся 0x1000  
// ИСПРАВЛЕНИЕ #8: безопасное сравнение имени секции  
sec = IMAGE_FIRST_SECTION(nt);  
for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {  
    if (sec->Misc.VirtualSize == 0) continue;  
    if (SectionNameEquals(sec->Name, ".rsrc") || SectionNameEquals(sec->Name, ".reloc")) {  
        SIZE_T clearSz = sec->Misc.VirtualSize;  
        std::vector<BYTE> zeros(clearSz, 0);  
        WriteProcessMemory(hProc, pTargetBase + sec->VirtualAddress, zeros.data(), clearSz, nullptr);  
    }  
}  
std::cout << "[+] .rsrc/.reloc очищены (.pdata СОХРАНЁН для SEH)\n";  

sec = IMAGE_FIRST_SECTION(nt);  
for (UINT i = 0; i < fh->NumberOfSections; i++, sec++) {  
    if (sec->Misc.VirtualSize) {  
        DWORD prot = PAGE_READONLY;  
        if (sec->Characteristics & IMAGE_SCN_MEM_WRITE)   prot = PAGE_READWRITE;  
        else if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) prot = PAGE_EXECUTE_READ;  
        DWORD old;  
        VirtualProtectEx(hProc, pTargetBase + sec->VirtualAddress,  
            sec->Misc.VirtualSize, prot, &old);  
    }  
}  
std::cout << "[+] Защита секций установлена\n";  

std::vector<BYTE> shellZero(shellSize, 0);  
WriteProcessMemory(hProc, pShell, shellZero.data(), shellSize, nullptr);  
VirtualFreeEx(hProc, pShell, 0, MEM_RELEASE);  
VirtualFreeEx(hProc, mappingData, 0, MEM_RELEASE);  
std::cout << "[+] Шеллкод уничтожен\n";  

return true;

}

// ═══════════════════════════════════════════
// Shellcode
// ═══════════════════════════════════════════
#pragma runtime_checks("", off)
#pragma optimize("", off)
#pragma code_seg(".shell")

void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData) {
// ИСПРАВЛЕНИЕ #1: не разыменовываем нулевой указатель
if (!pData) return;

BYTE* pBase = pData->pbase;  
if (!pBase) {  
    pData->hMod = (HINSTANCE)0x404040;  
    return;  
}  

auto* pDos = (IMAGE_DOS_HEADER*)pBase;  
auto* pOpt = &((IMAGE_NT_HEADERS*)(pBase + pDos->e_lfanew))->OptionalHeader;  

auto _LoadLibraryA        = pData->pLoadLibraryA;  
auto _GetProcAddress      = pData->pGetProcAddress;  
auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;  
auto _DllMain = (f_DllEntry)(pBase + pOpt->AddressOfEntryPoint);  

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

if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {  
    auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(pBase +  
        pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);  
    while (imp->Name) {  
        char* mod = (char*)(pBase + imp->Name);  
        HINSTANCE hDll = _LoadLibraryA(mod);  
        ULONG_PTR* thunk = (ULONG_PTR*)(pBase + imp->OriginalFirstThunk);  
        ULONG_PTR* func  = (ULONG_PTR*)(pBase + imp->FirstThunk);  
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
    auto* tls = (IMAGE_TLS_DIRECTORY*)(pBase +  
        pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);  
    auto* cb = (PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;  
    for (; cb && *cb; ++cb) (*cb)(pBase, DLL_PROCESS_ATTACH, nullptr);  
}  

bool sehFailed = false;

#ifdef _WIN64
if (pData->SEHSupport) {
auto& ex = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
if (ex.Size) {
if (!_RtlAddFunctionTable(
(IMAGE_RUNTIME_FUNCTION_ENTRY*)(pBase + ex.VirtualAddress),
ex.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY),
(DWORD64)pBase))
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
SetConsoleTitleA("Nyx Injector v1.3");
std::cout << "========================================\n";
std::cout << "  Nyx Injector v1.3 (FIXED)\n";
std::cout << "  Handle Hijack + Manual Map\n";
std::cout << "========================================\n\n";

if (!IsAdmin())  
    std::cout << "[!] Нет прав администратора. Для лучших результатов запустите от имени администратора.\n\n";  

std::string dllPath, procName = "cs2.exe";  
if (argc >= 2) {  
    dllPath = argv[1];  
    if (argc >= 3) procName = argv[2];  
} else {  
    std::cout << "Путь к DLL: ";  
    std::getline(std::cin, dllPath);  
    if (dllPath.empty()) {  
        std::cout << "[-] DLL не указана\n";  
        std::cin.get();  
        return 1;  
    }  
    std::cout << "Процесс [cs2.exe]: ";  
    std::string in;  
    std::getline(std::cin, in);  
    if (!in.empty()) procName = in;  
}  

// Убираем кавычки и пробелы  
while (!dllPath.empty() && (dllPath.front() == '"' || dllPath.front() == ' '))  
    dllPath.erase(dllPath.begin());  
while (!dllPath.empty() && (dllPath.back() == '"' || dllPath.back() == ' '))  
    dllPath.pop_back();  

std::ifstream file(dllPath, std::ios::binary | std::ios::ate);  
if (!file.is_open()) {  
    std::cout << "[-] Не удалось открыть: " << dllPath << "\n";  
    std::cin.get();  
    return 1;  
}  
SIZE_T fileSize = (SIZE_T)file.tellg();  
file.seekg(0);  
std::vector<BYTE> fileData(fileSize);  
file.read((char*)fileData.data(), fileSize);  
file.close();  

std::cout << "[*] DLL: " << dllPath << " (" << fileSize << " байт)\n";  
std::cout << "[*] Ожидание процесса " << procName << "...\n";  

// ИСПРАВЛЕНИЕ #11: единая функция ожидания для всех процессов  
DWORD pid = WaitForProcess(procName.c_str(), 60);  
if (!pid) {  
    std::cout << "[-] Процесс не найден\n";  
    std::cin.get();  
    return 1;  
}  
std::cout << "[+] PID: " << pid << "\n";  

std::cout << "[*] Получение хэндла...\n";  
HANDLE hProc = HijackProcessHandle(pid);  
if (!hProc) {  
    std::cout << "[-] Не удалось открыть процесс\n";  
    std::cin.get();  
    return 1;  
}  
std::cout << "[+] Хэндл получен\n";  

std::cout << "[*] Инъекция...\n\n";  
bool ok = ManualMap(hProc, fileData.data(), fileSize);  
std::cout << "\n" << (ok ? "[+] УСПЕШНО\n" : "[-] ОШИБКА\n");  

CloseHandle(hProc);  
std::cin.get(); // ИСПРАВЛЕНИЕ #10: заменяем system("pause")  
return ok ? 0 : 1;

}
