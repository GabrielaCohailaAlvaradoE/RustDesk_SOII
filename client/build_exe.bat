@echo off
title Compilador del Agente de Telemetria Windows - UPT
echo ==============================================================
echo Compilando Agente de Telemetria RustDesk a ejecutable .EXE
echo ==============================================================

cd /d "%~dp0"

echo 1. Instalando PyInstaller...
pip install pyinstaller requests psutil Pillow

echo 2. Generando ejecutable portable...
pyinstaller --noconfirm --onedir --windowed --name "RustDeskTelemetryAgent" ^
    agent.py

REM El agente lee config.ini junto al .exe: se copia para que sea editable
copy /Y config.ini "dist\RustDeskTelemetryAgent\config.ini" >nul

echo.
echo ==============================================================
echo Compilacion exitosa.
echo El ejecutable se encuentra en: dist\RustDeskTelemetryAgent\
echo ==============================================================
pause
