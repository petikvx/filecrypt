@echo off
rem ===========================================================================
rem Script de compilation TASM 5 pour filecrypt.asm (Win32 GUI)
rem Ajustez TASM_DIR si TASM 5 est installe dans un autre dossier.
rem ===========================================================================

set TASM_DIR=C:\TASM
if exist "%TASM_DIR%\BIN\tasm32.exe" (
    set PATH=%TASM_DIR%\BIN;%PATH%
)

echo [1/3] Compilation des ressources...
brcc32 filecrypt.rc
if errorlevel 1 goto err

echo [2/3] Assemblage de filecrypt.asm...
tasm32 /ml /m3 /z filecrypt.asm
if errorlevel 1 goto err

echo [3/3] Edition de liens...
tlink32 /Tpe /aa /c /x filecrypt.obj,,,import32.lib,,filecrypt.res
if errorlevel 1 goto err

if exist filecrypt.obj del filecrypt.obj
if exist filecrypt.res del filecrypt.res

echo.
echo Succes : filecrypt.exe a ete cree.
goto end

:err
echo.
echo Echec de la compilation. Verifiez que tasm32, tlink32 et import32.lib sont accessibles.
exit /b 1

:end
