@echo off
rem Local build wrapper: Windows GNU toolchain + llvm-mingw.
rem
rem On this machine MSVC is installed without the Windows SDK import libs
rem (kernel32.lib etc.), so MSVC cannot link. The GNU toolchain is installed
rem and llvm-mingw provides the sysroot; rustc also asks for libgcc and
rem libgcc_eh, satisfied by the stubs in .toolchain\mingw-stubs.
rem
rem Usage:  scripts\cargo-gnu.cmd check --workspace
rem         scripts\cargo-gnu.cmd test -p fio-core
rem         scripts\cargo-gnu.cmd build --release -p fio-app
rem
rem CI (GitHub Actions) uses MSVC normally.
setlocal EnableExtensions

set "MINGW=C:\Users\alikw\AppData\Local\Microsoft\WinGet\Packages\MartinStorsjo.LLVM-MinGW.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\llvm-mingw-20261117-ucrt-x86_64\bin"
set "STUBS=%~dp0..\.toolchain\mingw-stubs"
set "PATH=%MINGW%;%PATH%"
set "RUSTFLAGS=-Lnative=%STUBS%"

cd /d "%~dp0.."
cargo +stable-x86_64-pc-windows-gnu %*
exit /b %ERRORLEVEL%
