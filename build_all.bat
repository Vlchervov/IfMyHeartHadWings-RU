@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo [1/3] Сборка .ws2...
python 2_build_ws2.py
if errorlevel 1 (
    echo Ошибка при сборке .ws2!
    pause
    exit /b 1
)

echo [2/3] Обновление манифеста replacements.txt...
(for %%F in (3_ws2_ready\*.ws2) do @echo %%~nxF^|..\3_ws2_ready\%%~nxF) > ARC_Packer_Universal_batch\replacements.txt

echo [3/3] Упаковка Rio_RU.arc по манифесту...
cd ARC_Packer_Universal_batch
if exist Rio_RU.arc del /f /q Rio_RU.arc
ARC_Packer_Universal.exe Rio.arc Rio_RU.arc --manifest replacements.txt
if errorlevel 1 (
    echo Ошибка при упаковке .arc!
    pause
    exit /b 1
)

echo.
echo Готово! Свежий Rio_RU.arc собран в папке ARC_Packer_Universal_batch.
pause
