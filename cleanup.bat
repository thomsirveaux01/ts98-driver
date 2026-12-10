@echo off
cd /d "C:\DOCUME~1\ANDREW~1\Desktop\SFTP\ts98min"
del /q hello.c hello.obj hello2.obj clout.txt probebuild.log diag.bat diag2.bat diag3.bat cleanup.bat >nul 2>&1
echo --- remaining ---
dir /b
