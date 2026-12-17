Write-Host "Starting SOC Lab (Target: 8081 | SIEM Console: 8082 | Syslog UDP: 5514)..." -ForegroundColor Yellow
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
python lab/soc_lab_server.py --host 0.0.0.0 --target-port 8081 --siem-port 8082 --syslog-port 5514
