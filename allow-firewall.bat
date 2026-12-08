@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title LAN Control - 防火墙放行

net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo 请右键点击本文件，选择“以管理员身份运行”。
    echo.
    pause
    exit /b 1
)

echo.
echo 正在为 LAN Control 放行 TCP 47821 入站（所有网络配置文件）...
echo 该端口只接受使用配对密钥认证的连接。
echo.
netsh advfirewall firewall delete rule name="LAN Control TCP 47821" >nul 2>&1
netsh advfirewall firewall add rule name="LAN Control TCP 47821" dir=in action=allow protocol=TCP localport=47821 profile=any
if errorlevel 1 (
    echo.
    echo 添加失败，请确认是以管理员身份运行。
) else (
    echo.
    echo 已放行。现在可以在主机上双击 start-host.bat。
)
echo.
pause
