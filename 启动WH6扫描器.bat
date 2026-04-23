@echo off
chcp 65001 >nul
title WH6 数据提取器
echo.
echo  ========================================
echo   WH6 数据提取器 v1.0
echo   需要: 以管理员身份运行
echo  ========================================
echo.

:: 检查管理员权限
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [警告] 未以管理员身份运行！
    echo 请右键此文件，选择"以管理员身份运行"
    echo.
    pause
    exit /b 1
)

echo [OK] 已获取管理员权限
echo.

:: 检查 Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未找到 Python！请先安装 Python 3.x
    pause
    exit /b 1
)

echo [OK] Python 环境
echo.

:: 启动 GUI
echo 正在启动...
cd /d "%~dp0"
python wh6_gui.py

pause
