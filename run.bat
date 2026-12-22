@echo off
title VigCrypt 256 - Extended Vigenere Cipher
cd /d "%~dp0"

set "PYEXE=%USERPROFILE%\miniconda3\python.exe"
if not exist "%PYEXE%" set "PYEXE=python"

echo Menjalankan server VigCrypt 256 di http://127.0.0.1:5000 ...
echo Tekan CTRL+C di jendela ini untuk menghentikan server.
echo.

start "" http://127.0.0.1:5000
"%PYEXE%" app.py
pause
