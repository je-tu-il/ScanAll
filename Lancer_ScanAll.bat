@echo off
title ScanAll - Scanner Reseau ^& Detection d'Applications
chcp 65001 > nul
cd /d "%~dp0"

echo ======================================================================
echo           SCANALL - SCANNER RESEAU ET AUDIT DE LOGICIELS
echo ======================================================================
echo.
echo Demarrage de ScanAll...
echo.

python scanall.py

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Une erreur est survenue lors de l'execution.
    pause
)
