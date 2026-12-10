@echo off
rem ===========================================================================
rem  build.bat - compile ts98min.sys with Visual C++ 6.0 + the Windows DDK.
rem
rem  Paths below are for the QEMU/Windows 2000 build VM:
rem    C:\WINDDK\3790.1830  (Windows Server 2003 SP1 DDK)
rem    C:\Program Files\Microsoft Visual Studio\VC98
rem
rem  NOTE the DDK layout. 3790.1830 splits DDK headers (inc\ddk\w2k) from
rem  platform headers (inc\w2k - ndis.h needs guiddef.h from there), and puts
rem  libs under lib\<platform>\i386 rather than lib\i386\free. A flat Windows
rem  2000 DDK needs different values.
rem ===========================================================================
setlocal

if "%DDK%"==""  set DDK=C:\WINDDK\3790.1830
if "%VC98%"=="" set VC98=C:\Program Files\Microsoft Visual Studio\VC98

call "%VC98%\Bin\VCVARS32.BAT" >nul 2>&1
if not exist "%VC98%\Bin\cl.exe" (echo ERROR: VC6 cl.exe not found under "%VC98%" & exit /b 1)

cd /d "%~dp0"
rem  inc\ddk\wdm\w2k MUST be on the path: ndis.h includes <wdm.h> when
rem  NDIS_WDM=1, and wdm.h lives there, not in inc\ddk\w2k.
set INCLUDE=%CD%;%DDK%\inc\ddk\wdm\w2k;%DDK%\inc\ddk\w2k;%DDK%\inc\w2k;%DDK%\inc\crt;%DDK%\inc\ddk;%DDK%\inc;%INCLUDE%
set LIB=%DDK%\lib\w2k\i386;%DDK%\lib\i386\free;%DDK%\libfre\i386;%LIB%

rem  /Zp8 is MANDATORY, not a preference: NdisMEthIndicateReceive is a macro
rem  that casts the handle to PNDIS_MINIPORT_BLOCK and dereferences two fields
rem  at fixed offsets. Wrong packing means calling through garbage.
rem
rem  /nodefaultlib: no CRT. w9xmem.c supplies memset/memcpy.
rem  ndis.lib is the whole NDIS surface. ntoskrnl.lib is here ONLY because
rem  IoCompleteRequest expands to IofCompleteRequest, which is an NTOSKRNL
rem  export and cannot be avoided if we complete an IRP at all. The linker
rem  pulls only referenced symbols out of an import library, so this should
rem  cost exactly ONE NTOSKRNL import. Verify with dumpbin after the build
rem  rather than assuming it.
rem  NDIS_WDM=1 is LOAD-BEARING, and its absence is what produced
rem  "error C2146: missing ')' before identifier 'Irp'".
rem
rem  ndis.h line 47 is  #if (BINARY_COMPATIBLE && !NDIS_WDM).  With
rem  BINARY_COMPATIBLE=1 and NDIS_WDM undefined, that branch installs a STUB
rem  SET of internal typedefs (ndis.h:3475-3535) so the NDIS prototypes can
rem  compile. The stub set defines PDEVICE_OBJECT and PDRIVER_DISPATCH but NOT
rem  PIRP, IO_STACK_LOCATION, CTL_CODE, STATUS_*, or IoCompleteRequest — hence
rem  PDEVICE_OBJECT parsed and PIRP did not. It also #defines _NTDDK_, which
rem  silently blocks a later #include <ntddk.h>, so you cannot just add that.
rem
rem  Setting NDIS_WDM=1 sends ndis.h down the #else at line 4350, which
rem  #includes <wdm.h> — the real header, with the complete IRP definitions.
rem  BINARY_COMPATIBLE stays 1, so the 9x-compatible NDIS function subset is
rem  still selected. This is exactly what SoftEther's Neo9x does for its WIN9X
rem  build (se/src/Neo/NDIS5.h:37 sets NDIS_WDM 1 alongside BINARY_COMPATIBLE 1).
set CF=/c /nologo /Zp8 /Gy /W3 /Gz /D_X86_=1 /Di386=1 /DWIN32=100 /DWINNT=1 /D_WIN32_WINNT=0x0500 /DNDIS50_MINIPORT /DNDIS_MINIPORT_DRIVER /DBINARY_COMPATIBLE=1 /DNDIS_WDM=1 /FIcompat.h

rem ===========================================================================
rem  Record what we are about to build, and prove it afterwards.
rem
rem  A failed UPLOAD plus a successful compile of the PREVIOUS source produces a
rem  perfectly valid .sys that is silently the old code. Measured 2026-12-09:
rem  the SFTP put failed with "Permission denied", build.bat still printed
rem  "Built:", and the resulting .sys was byte-identical in size to the
rem  previous build. Only a byte-count comparison caught it.
rem
rem  So: stamp the source size and timestamp BEFORE building, and print both.
rem ===========================================================================
echo --- source under test ---
dir ts98min.c
if not exist ts98min.c (echo ERROR: ts98min.c is not here & exit /b 1)

rem  Clear stale intermediates first: if a compile fails part-way, an .obj from
rem  the PREVIOUS build must not be left behind for the linker to pick up.
del ts98min.obj w9xmem.obj >nul 2>&1

cl %CF% ts98min.c
if errorlevel 1 goto err
cl %CF% w9xmem.c
if errorlevel 1 goto err

link /nologo /release /driver /align:512 /base:0x10000 /subsystem:native ^
     /entry:DriverEntry@8 /nodefaultlib /out:"%~dp0..\ts98min.sys" ^
     ts98min.obj w9xmem.obj ndis.lib ntoskrnl.lib
if errorlevel 1 goto err

del *.obj >nul 2>&1
echo.
echo ======================================================
echo  Built: %~dp0..\ts98min.sys
echo ======================================================
goto :eof

:err
echo.
echo BUILD FAILED - see the errors above.
exit /b 1
