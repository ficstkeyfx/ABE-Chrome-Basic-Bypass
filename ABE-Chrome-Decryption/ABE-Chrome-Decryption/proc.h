#include <Windows.h>
#include <TlHelp32.h>
#include <iostream>
#pragma once

DWORD GetPidByName(const wchar_t* procname);

DWORD GetMainChromePid();

DWORD CreateChromeProcess(std::string exePath, bool isSuspended, HANDLE& outProcessHandle, HANDLE& outThreadHandle);

bool MakeProcessImmortal(HANDLE hProcess);