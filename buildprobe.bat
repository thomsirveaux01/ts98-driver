@echo off
rem ===========================================================================
rem  buildprobe.bat - compile ts98probe.c, the userspace test for ts98min.sys
rem
rem  Not a driver: no DDK, no /Zp8, no /nodefaultlib. An ordinary Win32 console
rem  program that opens \\.\TS98MINIPORT and fires IOCTLs, and it must run on
rem  the Windows 98 SE guest.
rem
rem   /MT  static CRT. The default /MD would pull in msvcrt.dll, whose version
rem        on the guest is not the one VC6 was developed against. Static
rem        linking removes the question - kernel32 only.
rem   No /O flags. Default /Od. Nothing here is hot.
rem
rem  Compile and link are SEPARATE steps. A one-line `cl file.c` was measured
rem  on this box to produce an .obj and exit 0 without producing an exe, with
rem  no error on screen or in a redirected log.
rem
rem  ERRORLEVEL is read OUTSIDE any parenthesized block. Inside `( ... ) >log`
rem  the whole block is expanded at parse time, so %ERRORLEVEL% reports the
rem  value from BEFORE the block ran - it lies. Every check here is a plain
rem  sequential `if errorlevel 1`, which is the form that cannot mislead.
rem ===========================================================================
setlocal

if "%VC98%"=="" set VC98=C:\Program Files\Microsoft Visual Studio\VC98

call "%VC98%\Bin\VCVARS32.BAT" >nul 2>&1
if not exist "%VC98%\Bin\cl.exe" (echo ERROR: VC6 cl.exe not found under "%VC98%" & exit /b 1)

cd /d "%~dp0"

del ts98probe.obj >nul 2>&1
del T98PROBE.EXE  >nul 2>&1

rem  NOTE: no /Fo switch. VC6 on this box SILENTLY does nothing when given
rem  /Fo:name with a COLON - it prints the source filename, returns 0, writes
rem  no .obj, and prints no error at all. Measured directly: /Fo:hello.obj
rem  -> MISSING, /Fohello.obj -> PRESENT, no switch -> PRESENT. Only one file
rem  is compiled here, so the default name is exactly what we want anyway.
rem  The artefact check below is what caught this; an exit code alone lied.
echo === compile ===
cl /nologo /W3 /MT /c ts98probe.c
if errorlevel 1 goto err

rem  Do not trust the exit code alone - prove the artefact exists. This is the
rem  check that caught a compile that "succeeded" and produced nothing.
if not exist ts98probe.obj (
  echo *** cl reported success but ts98probe.obj is not here ***
  goto err
)
echo --- compile ok, ts98probe.obj present ---

echo === link ===
link /nologo /subsystem:console /out:T98PROBE.EXE ts98probe.obj
if errorlevel 1 goto err

if not exist T98PROBE.EXE (
  echo *** link reported success but T98PROBE.EXE is not here ***
  goto err
)

echo.
echo ======================================================
echo  Built: %CD%\T98PROBE.EXE
echo ======================================================
dir T98PROBE.EXE
del ts98probe.obj >nul 2>&1
goto end

:err
echo.
echo *** BUILD FAILED ***
dir ts98probe.* T98PROBE.EXE 2>nul
:end
endlocal