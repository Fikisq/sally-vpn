@echo off
setlocal
cd /d "%~dp0"
set "LAB_DIR=%~dp0"
if not exist "%LAB_DIR%.work\ssh_config" (
    if defined SALLY_LAB_DIR if exist "%SALLY_LAB_DIR%\.work\ssh_config" (
        set "LAB_DIR=%SALLY_LAB_DIR%\"
    )
)
set "TEMP=%LAB_DIR%.tmp"
set "TMP=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%"
set "SSH_CFG=%LAB_DIR%.work\ssh_config"
set "LAB_CMD=%LAB_DIR%.work\Lab.cmd"
if /i "%~1"=="start" goto start
if /i "%~1"=="stop" goto stop
if /i "%~1"=="status" goto status
if /i "%~1"=="doctor" goto doctor
if /i "%~1"=="preview" goto preview
if /i "%~1"=="plan" goto plan
if not "%~1"=="" exit /b 2
ssh.exe -t -F "%SSH_CFG%" sally-master "cd /opt/sally-deploy && python3 -B sally.py"
exit /b %errorlevel%
:start
for %%n in (Master Germany Netherlands Finland) do (
    call "%LAB_CMD%" Start %%n
    if errorlevel 1 exit /b 1
)
echo Waiting for SSH...
for %%n in (master germany netherlands finland) do (
    call :ready %%n
    if errorlevel 1 exit /b 1
)
goto status
:ready
ssh.exe -o ConnectionAttempts=18 -o ConnectTimeout=4 -F "%SSH_CFG%" sally-%1 hostname
exit /b %errorlevel%
:stop
for %%n in (Finland Netherlands Germany Master) do call "%LAB_CMD%" Stop %%n
exit /b %errorlevel%
:status
call "%LAB_CMD%" Status
exit /b %errorlevel%
:doctor
ssh.exe -F "%SSH_CFG%" sally-master "cd /opt/sally-deploy && python3 -B sally.py doctor"
exit /b %errorlevel%
:preview
ssh.exe -t -F "%SSH_CFG%" sally-master "cd /opt/sally-deploy && python3 -B sally.py preview"
exit /b %errorlevel%
:plan
ssh.exe -F "%SSH_CFG%" sally-master "cd /opt/sally-deploy && python3 -B sally.py plan"
exit /b %errorlevel%
