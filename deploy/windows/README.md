# Диагностика маршрута home-kai

Windows-сборка kai-agent работает с уже установленным туннелем WireGuard
`home-kai` с одним IPv4-пиром и адресом хаба в туннеле `100.87.0.1`.
Управление ключами и запуск туннеля остаются в WireGuard.

Сборка из корня проекта в PowerShell и установка от администратора

```powershell
go build -trimpath -ldflags="-s -w" -o kai-agent.exe ./cmd/kai-agent
if ($LASTEXITCODE) { throw 'Build failed' }
.\kai-agent.exe check
if ($LASTEXITCODE) { throw 'Check the tunnel before installation' }
.\deploy\windows\install-check.ps1 -Source .\kai-agent.exe -SHA256 (Get-FileHash .\kai-agent.exe).Hash
```

Задача `HomeKai-RouteCheck` запускает `kai-agent.exe check` от SYSTEM при загрузке и каждые две минуты. Установка проверки нужна только там, где требуется наблюдать за отдельным маршрутом к хабу. На обычных клиентах достаточно штатного WireGuard.

Проверка не меняет маршруты. Если сохранён постоянный маршрут к хабу, агент сравнивает его с активным маршрутом и шлюзом этого интерфейса. Ошибка проверки отражается в `LastTaskResult` команды `Get-ScheduledTaskInfo HomeKai-RouteCheck`. Для подробностей запусти `kai-agent.exe check` от администратора. Старое имя команды `recover` запускает ту же проверку без изменений.

Удаление задачи и исполняемого файла

```powershell
Unregister-ScheduledTask -TaskName HomeKai-RouteCheck -Confirm:$false
Remove-Item "$env:ProgramFiles\HomeKai\kai-agent.exe"
```
