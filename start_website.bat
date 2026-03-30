@echo off
cd /d "%~dp0"

echo Starting URL Shortener website...

if not exist ".env" (
    if exist "myenv.env" (
        copy /Y "myenv.env" ".env" >nul
        echo Copied settings from myenv.env into .env
    ) else (
        copy /Y ".env.example" ".env" >nul
        echo Created .env with default settings.
    )
)

if not exist "venv\Scripts\python.exe" (
    echo Virtual environment not found. Creating one...
    py -3 -m venv venv
    if errorlevel 1 goto :error
)

echo Installing required packages...
venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto :error

echo Opening website in your browser...
start "" http://127.0.0.1:5000

echo Running Flask app on http://127.0.0.1:5000
venv\Scripts\python.exe app.py
if errorlevel 1 goto :error

goto :eof

:error
echo.
echo The website could not start.
echo 1. Make sure Python is installed.
echo 2. Check the terminal for Flask or SQLite errors.
pause
