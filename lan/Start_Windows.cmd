@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto deps
where py >nul 2>nul
if errorlevel 1 goto python
py -3 -m venv ".venv"
if errorlevel 1 goto end
goto deps
:python
python -m venv ".venv"
if errorlevel 1 goto end
:deps
".venv\Scripts\python.exe" -c "import cryptography" >nul 2>nul
if not errorlevel 1 goto run
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto end
:run
".venv\Scripts\python.exe" server.py
:end
pause
