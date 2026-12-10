@echo off
rem ===========================================================================
rem  buildsweep.bat - compile ts98sweep.c into T98SWEEP.EXE (Test H probe).
rem
rem  This is buildprobe.bat with the filenames changed, deliberately: the probe
rem  build recipe on this box has been proven and its traps are written down
rem  there. Do not "improve" it here.
rem
rem  Not a driver: no DDK, no /Zp8, no /nodefaultlib. An ordinary Win32 console
rem  program that opens \\.\TS98MINIPORT and fires IOCTLs on the 98 SE guest.
rem
rem   /MT  static CRT, so the guest's msvcrt.dll version is irrelevant.
rem   No /O flags. Default /Od. Nothing here is hot.
rem
rem  Compile and link are SEPARATE. A one-line `cl file.c` was measured on this
rem  box to produce an .obj, exit 0, and write NO exe, printing no error.
rem
rem  NO /Fo: WITH A COLON. VC6 here silently does nothing: it prints the source
rem  filename, returns 0, writes no .obj, prints no error. Measured.
rem
rem  ERRORLEVEL is read OUTSIDE any parenthesized block - inside one it is
rem  expanded before the block runs and reports a stale value.
rem
rem  Prove the artefact, never trust the exit code.
rem ===========================================================================
setlocal

if "%VC98%"=="" set VC98=C:\Program Files\Microsoft Visual Studio\VC98

call "%VC98%\Bin\VCVARS32.BAT" >nul 2>&1
if not exist "%VC98%\Bin\cl.exe" (echo ERROR: VC6 cl.exe not found under "%VC98%" & exit /b 1)

cd /d "%~dp0"

if not exist ts98sweep.c (echo ERROR: ts98sweep.c is not here & exit /b 1)

echo --- source under test ---
dir ts98sweep.c

del ts98sweep.obj >nul 2>&1
del T98SWEEP.EXE  >nul 2>&1

echo === compile ===
cl /nologo /W3 /MT /c ts98sweep.c
if errorlevel 1 goto err

if not exist ts98sweep.obj (
  echo *** cl reported success but ts98sweep.obj is not here ***
  goto err
)
echo --- compile ok, ts98sweep.obj present ---

echo === link ===
link /nologo /subsystem:console /out:T98SWEEP.EXE ts98sweep.obj
if errorlevel 1 goto err

if not exist T98SWEEP.EXE (
  echo *** link reported success but T98SWEEP.EXE is not here ***
  goto err
)

echo.
echo ======================================================
echo  Built: %CD%\T98SWEEP.EXE
echo ======================================================
dir T98SWEEP.EXE
del ts98sweep.obj >nul 2>&1
goto end

:err
echo.
echo *** BUILD FAILED ***
dir ts98sweep.* T98SWEEP.EXE 2>nul
:end
endlocal
