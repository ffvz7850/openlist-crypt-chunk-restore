@echo off
rem Launch the GUI. Prefers a packaged exe next to this script, falls back to pythonw + source.
setlocal
cd /d "%~dp0"
for %%F in (OpenList*.exe) do (
    start "" "%%~fF"
    goto :eof
)
where pythonw >nul 2>nul
if errorlevel 1 (
    echo pythonw not found. Install Python 3.10+ and run: python crypt_restore_tool.py
    pause
    exit /b 1
)
start "" pythonw "crypt_restore_tool.py"
