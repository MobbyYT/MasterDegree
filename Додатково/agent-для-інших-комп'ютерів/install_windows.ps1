# Встановлення агента як служби Windows (PowerShell від імені адміністратора).
# Потрібні: Python 3.10+, пакет nssm (https://nssm.cc) у PATH.
$ErrorActionPreference = "Stop"
$dst = "C:\Program Files\sysmon-agent"
New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item "$PSScriptRoot\..\agent\sysmon_agent.py", "$PSScriptRoot\..\agent\config.yml", "$PSScriptRoot\..\agent\requirements.txt" $dst -Force
python -m venv "$dst\venv"
& "$dst\venv\Scripts\pip.exe" install -q -r "$dst\requirements.txt"
nssm install sysmon-agent "$dst\venv\Scripts\python.exe" "`"$dst\sysmon_agent.py`" -c `"$dst\config.yml`""
nssm set sysmon-agent Start SERVICE_AUTO_START
nssm set sysmon-agent AppExit Default Restart
New-NetFirewallRule -DisplayName "sysmon-agent" -Direction Inbound -Protocol TCP -LocalPort 9110 -RemoteAddress <IP_СЕРВЕРА_PROMETHEUS> -Action Allow
nssm start sysmon-agent
