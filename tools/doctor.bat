@echo off
:: doctor launcher - Built by Olivia - https://discord.gg/ojailbreaks
:: usage: doctor.bat [--json] [--strict]
set PYTHONIOENCODING=utf-8
python "%~dp0doctor.py" %*
