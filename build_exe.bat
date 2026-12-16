@echo off
rem Build a single-file portable exe with PyInstaller.
setlocal
cd /d "%~dp0"
set "PY=python"
where %PY% >nul 2>nul
if errorlevel 1 (
    echo Python not found in PATH.
    pause
    exit /b 1
)
"%PY%" -m pip install -U pyinstaller pynacl pycryptodome
"%PY%" -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "OpenList-Crypt-Chunk-Restore_v4.2" ^
    --icon app.ico ^
    crypt_restore_tool.py
echo.
echo Done. See the dist folder.
pause
