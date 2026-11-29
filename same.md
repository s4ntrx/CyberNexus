Get-Process | Where-Object { $_.ProcessName -like "CyberNexus.Agent*" -or $_.ProcessName -eq "dotnet" } | Select-Object Id, ProcessName, Path
