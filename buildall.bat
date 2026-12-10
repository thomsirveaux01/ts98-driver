@echo off
rem ===========================================================================
rem  buildall.bat - one SSH round trip: driver, Test G probe, Test H sweep.
rem
rem  Each step logs to its own file because the ssh channel wraps long lines
rem  and a compile error that scrolls past the last screenful is a compile
rem  error we did not see. Read the logs, not the console.
rem
rem  ERRORLEVEL is captured immediately after each CALL, on its own line,
rem  outside any parenthesized block - the only form that cannot report a
rem  stale value.
rem ===========================================================================
cd /d "%~dp0"

echo === driver ===
call build.bat      > build_drv.log 2>&1
echo DRIVER_ERRORLEVEL=%ERRORLEVEL%>> build_drv.log

echo === probe (Test G, must still build) ===
call buildprobe.bat > build_prb.log 2>&1
echo PROBE_ERRORLEVEL=%ERRORLEVEL%>> build_prb.log

echo === sweep (Test H) ===
call buildsweep.bat > build_swp.log 2>&1
echo SWEEP_ERRORLEVEL=%ERRORLEVEL%>> build_swp.log

echo.
echo ============ RESULT TAIL ============
type build_drv.log | findstr /i /c:error /c:Built /c:FAILED /c:present /c:ERRORLEVEL
echo ----
type build_prb.log | findstr /i /c:error /c:Built /c:FAILED /c:present /c:ERRORLEVEL
echo ----
type build_swp.log | findstr /i /c:error /c:Built /c:FAILED /c:present /c:ERRORLEVEL
echo ======================================
dir ..\ts98min.sys T98PROBE.EXE T98SWEEP.EXE 2>nul
echo ALLDONE
