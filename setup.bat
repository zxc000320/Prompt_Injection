@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
rem 처음 한 번만 실행: 파이썬 패키지, Ollama, 챗봇 모델 설치
rem 이 파일이 있는 폴더로 이동
cd /d "%~dp0"

set MODEL=exaone3.5:2.4b

echo ============================================
echo  프롬프트 인젝션 방어 시스템 - 사전 설치
echo ============================================
echo.

rem ---------- 1. 파이썬 확인 ----------
echo [1/4] 파이썬 확인
where python >nul 2>&1
if errorlevel 1 (
    echo 파이썬이 없습니다. 설치를 시작합니다.
    winget install -e --id Python.Python.3.11 --accept-package-agreements --accept-source-agreements
    if errorlevel 1 (
        echo 자동 설치에 실패했습니다. 아래 주소에서 직접 설치해 주세요.
        echo 설치할 때 "Add python.exe to PATH" 를 꼭 체크하세요.
        start "" https://www.python.org/downloads/
    ) else (
        echo 파이썬 설치 완료. 이 창을 닫고 setup.bat 을 한 번 더 실행해 주세요.
    )
    pause
    exit /b
)
python --version
echo.

rem ---------- 2. 파이썬 패키지 설치 ----------
echo [2/4] 파이썬 패키지 설치 (requirements.txt)
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo 패키지 설치에 실패했습니다. 위 오류 메시지를 확인해 주세요.
    pause
    exit /b
)
echo.

rem ---------- 3. Ollama 확인 ----------
echo [3/4] Ollama 확인
rem 방금 설치한 경우 PATH 가 아직 반영되지 않으므로 기본 설치 경로도 확인
set OLLAMA=ollama
where ollama >nul 2>&1
if errorlevel 1 (
    if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" (
        set OLLAMA="%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
    ) else (
        echo Ollama 가 없습니다. 설치를 시작합니다.
        winget install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements
        if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" (
            set OLLAMA="%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
        ) else (
            echo 자동 설치에 실패했습니다. 아래 주소에서 직접 설치한 뒤 setup.bat 을 다시 실행해 주세요.
            start "" https://ollama.com/download
            pause
            exit /b
        )
    )
)
%OLLAMA% --version
echo.

rem ---------- 4. 챗봇 모델 받기 ----------
echo [4/4] 챗봇 모델 받기 (%MODEL%, 약 1.6GB)
rem Ollama 가 꺼져 있으면 켜기 (Ollama 는 localhost:11434 에서 동작)
curl -s http://localhost:11434 >nul 2>&1
if errorlevel 1 (
    echo Ollama 켜는 중...
    start "" /min %OLLAMA% serve
    timeout /t 5 /nobreak >nul
)
%OLLAMA% pull %MODEL%
if errorlevel 1 (
    echo 모델 받기에 실패했습니다. 인터넷 연결을 확인한 뒤 다시 실행해 주세요.
    pause
    exit /b
)
echo.

echo ============================================
echo  설치 완료. 이제 start.bat 으로 실행하세요.
echo ============================================
pause
