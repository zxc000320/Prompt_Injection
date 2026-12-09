@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
rem 이 파일이 있는 폴더로 이동
cd /d "%~dp0"

rem Ollama 가 꺼져 있으면 켜기 (Ollama 는 localhost:11434 에서 동작)
curl -s http://localhost:11434 >nul 2>&1
if not %errorlevel%==0 (
    echo Ollama 켜는 중...
    start "" /min ollama serve
    timeout /t 5 /nobreak >nul
)

rem 대시보드 실행 (브라우저가 자동으로 열림, 끄려면 이 창을 닫기)
python -m streamlit run app.py
pause
