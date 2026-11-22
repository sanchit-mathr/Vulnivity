@echo off
cd /d "%~dp0"
".venv\Scripts\python.exe" -m pytest backend\tests\ %* 2>&1
