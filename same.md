Get-Process | Where-Object { $_.ProcessName -like "CyberNexus.Agent*" -or $_.ProcessName -eq "dotnet" } | Select-Object Id, ProcessName, Path
cd C:\path\to\that\folder
Select-String -Path appsettings.json -Pattern '"Token"'
Get-ChildItem Env: | Where-Object Name -like "Agent*"
- $cfg = Get-Content appsettings.json -Raw | ConvertFrom-Json
$cfg.Agent.Token.Length
$cfg.Agent.Token -ceq "acabc289f55d92b02a9697603dd8c78c5cc5d5d0419437d2"
- $token = "acabc289f55d92b02a9697603dd8c78c5cc5d5d0419437d2"
(Get-Content appsettings.json -Raw) -replace '"Token":\s*"[^"]*"', "`"Token`": `"$token`"" | Set-Content appsettings.json -Encoding utf8
$cfg = Get-Content appsettings.json -Raw | ConvertFrom-Json
$cfg.Agent.Token.Length
$cfg.Agent.Token -ceq $token
`aba4527e7a42bb5d09e3665026db1b428892878e8f9af4a9`
