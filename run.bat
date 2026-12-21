@echo off
setlocal

echo ====================================================================
echo  Email Threat Detection Platform - Windows Launcher (JDK 17 + Maven)
echo ====================================================================

rem Prefer JDK 17 if installed at standard path
if exist "C:\Program Files\Java\jdk-17.0.12\bin\java.exe" (
    set "JAVA_HOME=C:\Program Files\Java\jdk-17.0.12"
    set "PATH=%JAVA_HOME%\bin;%PATH%"
) else (
    for /d %%D in ("C:\Program Files\Java\jdk-17*" "C:\Program Files\Eclipse Adoptium\jdk-17*") do (
        if exist "%%D\bin\java.exe" (
            set "JAVA_HOME=%%D"
            set "PATH=%%D\bin;%PATH%"
        )
    )
)

rem Locate mvn on PATH or inside Maven Wrapper cache
where mvn >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    set "MVN_CMD=mvn"
) else (
    for /f "delims=" %%M in ('dir /b /s "%USERPROFILE%\.m2\wrapper\dists\mvn.cmd" 2^>nul') do (
        set "MVN_CMD=%%M"
    )
)

if not defined MVN_CMD (
    echo [ERROR] Maven was not found on PATH or in %USERPROFILE%\.m2\wrapper\dists.
    echo Please install Apache Maven 3.9+ and add its bin folder to PATH.
    exit /b 1
)

echo Using JAVA_HOME=%JAVA_HOME%
echo Using Maven=%MVN_CMD%
echo.
call "%MVN_CMD%" spring-boot:run
