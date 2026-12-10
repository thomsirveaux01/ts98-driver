@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" >nul 2>&1
cd /d "C:\DOCUME~1\ANDREW~1\Desktop\SFTP\ts98min"

echo === all obj/exe in this dir, before ===
dir /b *.obj *.exe 2>nul

echo.
echo === A: no /Fo at all (default naming) ===
del hello.obj >nul 2>&1
cl /nologo /c hello.c
echo errorlevel = %ERRORLEVEL%
if exist hello.obj (echo hello.obj: PRESENT) else (echo hello.obj: MISSING)

echo.
echo === B: /Fo without a colon ===
del hello2.obj >nul 2>&1
cl /nologo /Fohello2.obj /c hello.c
echo errorlevel = %ERRORLEVEL%
if exist hello2.obj (echo hello2.obj: PRESENT) else (echo hello2.obj: MISSING)

echo.
echo === any obj anywhere in this dir now ===
dir /b *.obj 2>nul
dir /b *hello* 2>nul

echo.
echo === is the compiler really VC6? ===
cl 2>&1 | findstr /i "Version"
endlocal