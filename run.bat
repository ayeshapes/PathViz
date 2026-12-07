@echo off
rem Thin Windows wrapper: double-click to start PathViz. All logic lives in run.py.
cd /d "%~dp0"
where py >nul 2>nul && (py -3 run.py %*) || (python run.py %*)
pause
