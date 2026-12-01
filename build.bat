@echo off
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [!] vswhere not found, install the VS build tools
    exit /b 1
)
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH (
    echo [!] no MSVC toolset found
    exit /b 1
)
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if not exist build mkdir build

echo [*] building stackverify
cl /nologo /std:c++17 /EHsc /O2 /W4 /utf-8 /Fo:build\ /Fe:build\stackverify.exe src\*.cpp || exit /b 1

echo [*] building tests
cl /nologo /std:c++17 /EHsc /O2 /W4 /utf-8 /Isrc /Fo:build\ /Fe:build\stackverify_tests.exe ^
    tests\test_main.cpp src\pe_image.cpp src\unwind.cpp src\walk.cpp src\detect.cpp src\modules.cpp || exit /b 1

build\stackverify_tests.exe
exit /b %errorlevel%
