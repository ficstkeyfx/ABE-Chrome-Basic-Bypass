#ifdef _UNICODE
#undef UNICODE
#endif

#pragma comment(lib, "Dbghelp.lib")

#include <Windows.h>

#include <DbgHelp.h>
#include <TlHelp32.h>

#include <algorithm>
#include <format>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <vector>
#include <cctype>

std::string GetAbsolutePath(const std::string& relativePath) {
    char buffer[MAX_PATH];
    if (GetFullPathNameA(relativePath.c_str(), MAX_PATH, buffer, NULL)) {
        return std::string(buffer);
    }
    return relativePath;
}

void InjectByLoadLibrary(HANDLE processHandle, const std::string& dllPath)
{
    std::string fullPath = GetAbsolutePath(dllPath);

    DWORD fileAttr = GetFileAttributesA(fullPath.c_str());
    if (fileAttr == INVALID_FILE_ATTRIBUTES) {
        std::cerr << "[-] Error: DLL file not found at: " << fullPath << "\n";
        return;
    }

    size_t pathLen = fullPath.length() + 1;
    LPVOID remoteMemory = VirtualAllocEx(processHandle, NULL, pathLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!remoteMemory) {
        std::cerr << "[-] Failed to allocate memory. Error: " << GetLastError() << "\n";
        return;
    }

    if (!WriteProcessMemory(processHandle, remoteMemory, fullPath.c_str(), pathLen, NULL)) {
        std::cerr << "[-] Failed to write path. Error: " << GetLastError() << "\n";
        VirtualFreeEx(processHandle, remoteMemory, 0, MEM_RELEASE);
        return;
    }

    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    LPVOID loadLibraryAddr = (LPVOID)GetProcAddress(hKernel32, "LoadLibraryA");

    if (!loadLibraryAddr) {
        std::cerr << "[-] Failed to resolve LoadLibraryA.\n";
        VirtualFreeEx(processHandle, remoteMemory, 0, MEM_RELEASE);
        return;
    }

    std::cout << "[*] Injecting DLL via LoadLibrary: " << fullPath << "\n";

    HANDLE hRemoteThread = CreateRemoteThread(processHandle, NULL, 0,
        (LPTHREAD_START_ROUTINE)loadLibraryAddr,
        remoteMemory,
        0, NULL);

    if (!hRemoteThread) {
        std::cerr << "[-] CreateRemoteThread failed. Error: " << GetLastError() << "\n";
    }
    else {
        std::cout << "[+] Injection triggered! Waiting for execution...\n";

        WaitForSingleObject(hRemoteThread, 5000);

        DWORD exitCode = 0;
        GetExitCodeThread(hRemoteThread, &exitCode);
        if (exitCode == 0) {
            std::cerr << "[-] Remote LoadLibrary failed (ExitCode: 0). Check dependency or Architecture (x64/x86).\n";
        }
        else {
            std::cout << "[+] Success! Remote HMODULE: " << (void*)exitCode << "\n";
        }

        CloseHandle(hRemoteThread);
    }

    VirtualFreeEx(processHandle, remoteMemory, 0, MEM_RELEASE);
}