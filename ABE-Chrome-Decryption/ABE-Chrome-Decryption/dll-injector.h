#ifndef INJECTBYMANUALMAPPING_H
#define INJECTBYMANUALMAPPING_H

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

# pragma once

void InjectByLoadLibrary(HANDLE processHandle, const std::string& dllPath);

#endif // INJECTBYMANUALMAPPING_H