@echo off
setlocal
cd /d "%~dp0"

echo === Aegis build ===

where python >nul 2>nul
if errorlevel 1 (
    echo Python not found in PATH.
    exit /b 1
)

python -c "import PyInstaller" >nul 2>nul
if errorlevel 1 (
    echo Installing PyInstaller...
    python -m pip install --upgrade pyinstaller
    if errorlevel 1 exit /b 1
)

echo Cleaning previous build...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

echo Building Aegis.exe...
python -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --windowed ^
    --name Aegis ^
    --icon "assets\aegis.ico" ^
    --add-data "signatures;signatures" ^
    --add-data "assets;assets" ^
    --collect-submodules aegis ^
    --exclude-module pytest ^
    --exclude-module PIL ^
    run_gui.py
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)

echo.
echo Build complete: dist\Aegis\Aegis.exe
echo Optional CLI build:
echo   python -m PyInstaller --onefile --console --name aegis-cli --add-data "signatures;signatures" aegis\__main__.py
endlocal
