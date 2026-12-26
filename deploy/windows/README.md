# Восстановление маршрута home-kai

Windows-сборка kai-agent работает с уже установленным туннелем WireGuard
`home-kai` с одним IPv4-пиром и адресом хаба в туннеле `100.87.0.1`.
Управление ключами и запуск туннеля остаются в WireGuard.

Сборка из корня проекта в PowerShell и установка от администратора

```powershell
go build -trimpath -ldflags="-s -w" -o kai-agent.exe ./cmd/kai-agent
if ($LASTEXITCODE) { throw 'Build failed' }
.\kai-agent.exe check
if ($LASTEXITCODE) { throw 'Check the tunnel before installation' }
.\deploy\windows\install-recovery.ps1 -Source .\kai-agent.exe -SHA256 (Get-FileHash .\kai-agent.exe).Hash
```

Задача `HomeKai-RouteRecovery` запускает `kai-agent.exe recover` от SYSTEM
при загрузке и каждые две минуты. При выключенной службе или работающем
туннеле агент ничего не меняет. После двух неудачных проверок он обновляет
только маршрут /32 до внешнего адреса пира через физический интерфейс.
Изменения действуют в ActiveStore. При повторной неудаче агент пытается
вернуть предыдущий маршрут. При нескольких маршрутах /32 он останавливается
с ошибкой. Проверить результат можно через `Get-ScheduledTaskInfo HomeKai-RouteRecovery`.

Удаление задачи и исполняемого файла

```powershell
Unregister-ScheduledTask -TaskName HomeKai-RouteRecovery -Confirm:$false
Remove-Item "$env:ProgramFiles\HomeKai\kai-agent.exe"
```
