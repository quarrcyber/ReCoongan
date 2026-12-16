@echo off
setlocal
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 "%~dp0scripts\install_windows.py" %*
exit /b %errorlevel%

:use_python
where python >nul 2>nul
if errorlevel 1 goto missing_python
python "%~dp0scripts\install_windows.py" %*
exit /b %errorlevel%

:missing_python
echo Python 3.10 or newer is required. Install Python from https://www.python.org/downloads/windows/
echo Then reopen your terminal and run install-windows.cmd again.
exit /b 1
