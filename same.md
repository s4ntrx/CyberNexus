Get-Process | Where-Object { $_.ProcessName -like "CyberNexus.Agent*" -or $_.ProcessName -eq "dotnet" } | Select-Object Id, ProcessName, Path
cd C:\path\to\that\folder
Select-String -Path appsettings.json -Pattern '"Token"'
Get-ChildItem Env: | Where-Object Name -like "Agent*"
