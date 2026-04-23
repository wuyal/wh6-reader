@echo off
chcp 65001 >nul
title WH6 数据提取器 v2.0

:: 检查管理员权限
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [WARNING] Not running as Administrator!
    echo Right-click and select "Run as administrator"
    echo.
    echo Press any key to continue anyway...
    pause >nul
)

cd /d "%~dp0"
python wh6_gui.py
