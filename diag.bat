@echo off
rem  Minimal diagnostic: capture cl's output to a file with NO parenthesized
rem  block, then print it. The parenthesized form both misreported ERRORLEVEL
rem  and appeared to swallow the compiler's diagnostics.
setlocal
call "C:\Program Files\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" >nul 2>&1
cd /d "C:\DOCUME~1\ANDREW~1\Desktop\SFTP\ts98min"

del ts98probe.obj >nul 2>&1

echo --- running cl ---
cl /nologo /W3 /MT /c /Fo:ts98probe.obj ts98probe.c > clout.txt 2>&1
echo --- cl returned %ERRORLEVEL% ---
echo --- clout.txt ---
type clout.txt
echo --- end clout.txt ---
dir ts98probe.obj 2>nul
endlocal