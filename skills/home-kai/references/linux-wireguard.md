# Linux-сервер: статический WireGuard

Выбирать для фиксированного подключения через хаб без kai-agent. Статический пир получает готовый конфиг: изменение адреса/ключей хаба и маршрутов нужно применять отдельно. Для автоматического обновления netmap выбирать [kai-agent](computers.md).

## 1. Проверить сервер и существующий пир

Сверить SSH-пользователя и sudo, ОС, пакеты, интерфейсы и маршруты. На админской машине посмотреть `home-kai peer list --json`, `home-kai lock status --json` и `home-kai policy list --json`. Если пир уже существует, использовать сохранённый конфиг из sec; имя само по себе не повод создавать ещё один пир.

Интерфейс `kai0` может принадлежать работающему kai-agent. Для нового статического подключения выбирать свободное имя интерфейса; работающий агент заменять только в рамках явно поставленной задачи. Существующий WG-конфиг перед правкой сохранить с исходными правами в защищённую резервную копию.

В примере ниже `kai0` свободен, сервер доступен как `kaidstor@ne-proxy`. Эти значения и sec-ref заменить для своего устройства. Overlay-IP брать из ответа координатора: `100.87.0.3` — адрес уже настроенного NE, не адрес для каждого нового сервера.

## 2. Создать конфиг и сохранить в sec

Проверить `sec find NE_PROXY_WG_CONFIG`. Если конфиг уже сохранён, перейти к установке. При отсутствии пира и секрета создать пир без `--full`: по умолчанию его маршруты охватывают оверлей, обычный интернет остаётся на сервере. Приватный ключ находится в `data.conf_ini`; stdout CLI захватить внутри процесса.

Пример Python для админской машины, выполнить через файл или инструмент исполнения Python:

```python
import json
import subprocess

created = subprocess.run(
    ["home-kai", "peer", "create", "ne-proxy", "--json"],
    capture_output=True, text=True, check=False,
)
result = json.loads(created.stdout)
if created.returncode or result.get("exit"):
    raise RuntimeError("peer create failed; inspect the non-secret error")
peer = result["data"]
print({k: peer[k] for k in ("id", "name", "overlay_ip")}, flush=True)
saved = subprocess.run(
    ["sec", "set", "home-kai/NE_PROXY_WG_CONFIG", "--stdin", "--kind", "file"],
    input=peer["conf_ini"], capture_output=True, text=True,
)
if saved.returncode:
    raise RuntimeError("Peer already exists; config was not saved to sec. Stop and recover it; do not create a duplicate")
print("WireGuard config saved to sec")
```

Если изменяющая команда завершилась таймаутом, сначала сверить `peer list`, а не повторять создание. При включённом network lock подписать новый пир на админской машине: `home-kai lock sign --json`; проверить отсутствие ожидающих подписи привязок. Ключ `lock.key` остаётся на админской машине.

## 3. Выбрать DNS

Генерируемый конфиг содержит `DNS = <overlay-IP хаба>, kai`. На Linux wg-quick обрабатывает эту строку через resolvconf.

| Потребность | Действие |
|---|---|
| Сохранить текущий DNS сервера; достаточно IP или публичного DNS-имени сервиса | Удалить только строку `DNS` из устанавливаемой копии конфига. Исходный конфиг оставить в sec |
| Нужны внутренние имена `*.kai` | Настроить совместимый resolvconf либо интеграцию с текущим DNS-менеджером; проверить разрешение имени через DNS хаба |

Без строки `DNS` туннель и маршруты работают, но `*.kai` автоматически не разрешаются. Например, `cliproxy.kai.kaidstor.ru` — публичная A-запись с частным IP; она разрешается обычным DNS без настройки домена `kai`.

Подробности: [официальная документация wg-quick](https://git.zx2c4.com/wireguard-tools/tree/src/man/wg-quick.8), раздел `DNS`.

## 4. Установить и включить

На Debian/Ubuntu установить `wireguard-tools` штатным пакетным менеджером. Конфиг `/etc/wireguard/kai0.conf` должен быть `root:root`, `0600`; каталог — защищён от чтения другими пользователями. Перед записью добавить имя конфига в `.gitignore`, если каталог используется для хранения конфигураций в Git.

Передавать содержимое из sec через stdin SSH, не через argv и не через вывод инструмента. Например, `sec run home-kai --only NE_PROXY_WG_CONFIG -- python3 <локальный-скрипт>`: скрипт читает `os.environ["NE_PROXY_WG_CONFIG"]`, при выбранном сохранении DNS убирает только строку `DNS`, затем вызывает `ssh <пользователь>@<хост>` с `subprocess.run(..., input=config)`. На сервере принимать stdin и записывать конфиг под sudo с указанными правами. Пакеты, запись файла и запуск службы выполнять отдельно после проверки текущего состояния.

На сервере:

```sh
sudo systemctl enable --now wg-quick@kai0.service
sudo systemctl is-active wg-quick@kai0.service
sudo systemctl is-enabled wg-quick@kai0.service
sudo wg show kai0 latest-handshakes
ip -4 address show dev kai0
ip route get 100.87.0.1
```

С `wg show` использовать конкретное безопасное поле. `showconf` и `show ... dump` раскрывают приватный ключ. У oneshot-службы wg-quick нормальное состояние — `active (exited)`.

## 5. Подтвердить связь и сервис

С другого подключённого устройства выполнить `home-kai ping <overlay-IP> --json` и реальный запрос к нужному сервису. Проверить ненулевой свежий handshake и обратную доступность хаба. Без kai-agent на сервере команды `home-kai status/ping` через локальный сокет там недоступны; использовать инструменты WireGuard и проверку с админской машины.

Для частного сервиса привязать listener к overlay-IP; его unit запускать после `wg-quick@kai0.service`. Проверить DNS, доверенный TLS, отказ без ключа, успех с ключом и отказ через публичный IP. `home-kai publish` для этого сценария не требуется. При ACL сверить разрешённые пары тегов; для статического пира правила применяет хаб.

Реальный пример настройки NE: `kaidstor@ne-proxy` (`149.210.203.223`), WireGuard `kai0`, overlay `100.87.0.3`, конфиг в `home-kai/NE_PROXY_WG_CONFIG`, CLIProxy слушает `100.87.0.3:8317`. Эти значения — пример для диагностики, а текущую готовность подтверждать командами, включая наличие аккаунтов провайдера отдельно от доступности шлюза.
