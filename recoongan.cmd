@echo off
setlocal
if not exist "%~dp0.venv\Scripts\python.exe" goto missing_environment
"%~dp0.venv\Scripts\python.exe" -X utf8 -m recoongan %*
exit /b %errorlevel%

:missing_environment
echo ReCoongan is not installed in this folder yet.
echo Run "%~dp0install-windows.cmd" first.
exit /b 1
