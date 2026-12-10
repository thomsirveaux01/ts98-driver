@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" >nul 2>&1
cd /d "C:\DOCUME~1\ANDREW~1\Desktop\SFTP\ts98min"

echo === where is cl ===
where cl

echo === control: trivial hello.c ===
del hello.obj >nul 2>&1
cl /nologo /W3 /MT /c /Fo:hello.obj hello.c
echo hello errorlevel = %ERRORLEVEL%
if exist hello.obj (echo hello.obj: PRESENT) else (echo hello.obj: MISSING)

echo === the real thing: ts98probe.c ===
del ts98probe.obj >nul 2>&1
cl /nologo /W3 /MT /c /Fo:ts98probe.obj ts98probe.c
echo probe errorlevel = %ERRORLEVEL%
if exist ts98probe.obj (echo ts98probe.obj: PRESENT) else (echo ts98probe.obj: MISSING)

echo === sizes ===
dir hello.c ts98probe.c
endlocal
