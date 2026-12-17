# home-kai

Свой аналог Tailscale для homelab: доступ ко всем своим машинам по приватной оверлей-сети, **не открывая ни одного входящего порта** на них. Новые управляемые узлы Linux и macOS используют [KKTun IP](docs/kktun.md). Для действующих узлов и статических профилей сохраняется WireGuard.

Zero-dependency: три статических Go-бинаря, состояние в SQLite, никаких внешних сервисов. Свой координатор вместо Headscale/NetBird — цель была написать своё и получить рабочий инструмент для homelab. Pet-проект, лицензия [MIT](LICENSE).

> ⚠️ Домены/IP в этом репозитории — плейсхолдеры (`vpn.example.com`, `203.0.113.x`). Подставь адрес своего VPS.

Подробный гайд (как работает, как подключать устройства, диагностика): **[docs/tutor.html](docs/tutor.html)**.
Архитектурный план и roadmap: `plans/wondrous-strolling-finch.md`.

## Компоненты

| Бинарь | Где живёт | Что делает |
|---|---|---|
| `kai-coordinator` | VPS, TCP 8443 | enrollment по одноразовым токенам, раздача netmap (HTTP long-poll), admin API, **web UI на `/ui`**, `/metrics`, DNS-имена устройств |
| `kai-agent` | каждый узел (Linux/macOS, root) | KKTun IP или WireGuard, синхронизация пиров, p2p-prober, subnet router, /etc/hosts-имена, funnel-форвардеры (на хабе), кэш netmap |
| `kai-agent.exe` | [Windows с установленным WireGuard](deploy/windows/README.md) | Диагностика туннеля и постоянного маршрута без изменения сети |
| `home-kai` | админская машина | токены, узлы/маршруты, static peers с QR, публичные HTTPS-ссылки, `status`/`ping`, network lock |

Правило имён: `kai-*` — служебные бинарники и сеть (`kai-coordinator`, `kai-agent`, интерфейс `kai0`, имена `*.kai`), `home-kai` — админский CLI.

Базовая топология — hub-and-spoke: узлы держат исходящий туннель к хабу (VPS), хаб форвардит. Наружу открыт только VPS: TCP 8443 (координатор) и UDP 51820 (WireGuard). iPhone/Android/роутер подключаются официальным WireGuard-клиентом (`home-kai peer create` → QR).

На macOS по умолчанию маршруты до хаба выбирает система. Для прямого доступа к конкретному хабу через физическую сеть можно задать `kai-agent up --direct-hub 203.0.113.1`. Агент сверяет IPv4 хаба с WireGuard, проверяет интерфейс, шлюз и исходный IP после сетевых событий и раз в минуту. Если текущий путь через VPN работает, агент не создаёт новый маршрут. При неудачной проверке нового пути он удаляет свой временный маршрут. Существующий маршрут через VPN для отдельного адреса остаётся без изменений.

Ключевые свойства:
- **Data plane независим от control plane**: координатор может лежать — туннели работают (netmap кэшируется в state-файле агента).
- **Приватный ключ WireGuard не покидает узел** (кроме static peers — там иначе никак).
- TLS координатора — self-signed + пиннинг sha256-отпечатка в агенте: не нужен ни домен, ни CA, переживает смену IP.

## Фичи

- **Прямые p2p-соединения (M3).** Споки получают друг друга в netmap с кандидатами (LAN-адреса + reflexive-адреса, которые хаб видит по keepalive). Prober агента ставит пира с *пустыми* AllowedIPs — handshake пробивает NAT (обе стороны инициируют одновременно), а relay-путь через хаб не рвётся. После подтверждения пир получает свой `/32`, который побеждает `/16` хаба по longest prefix; стух handshake (>3 мин) — мгновенный откат на хаб. Путь виден в `home-kai status` (`direct`/`relay`).
- **Subnet router.** `kai-agent up --advertise-routes 192.168.1.0/24` — узел предлагает роутить свою LAN; в netmap подсеть попадает только после включения админом (UI-чекбокс или `home-kai node routes <id> --enable ...`). Анонсирующий узел сам включает форвардинг и ставит MASQUERADE/FORWARD-правила (DOCKER-USER-совместимо); агенты пропускают маршрут, если он конфликтует с их локальной сетью (docker-бриджи!).
- **Имена устройств.** Каждый агент ведёт блок в `/etc/hosts`: `ssh user@nas.kai`. Работает офлайн, без своего DNS. Отключается `--no-hosts`. Для static peers (телефоны/роутеры), где `/etc/hosts` недоступен, хаб поднимает DNS-резолвер на своём overlay-IP: отвечает на `*.kai` из netmap, остальное форвардит в 1.1.1.1/8.8.8.8; конфиг static peer прописывает его в `DNS =` вместе с search-доменом `kai` — с телефона работает и `nas.kai`, и просто `nas`.
- **Exit node для static peers.** Тумблер «полный туннель» в UI (или `home-kai peer create имя --full`): конфиг с `AllowedIPs 0.0.0.0/0` — весь трафик телефона идёт через VPS (хаб маскарадит наружу). IPv6 сознательно не заворачивается.
- **Проброс портов (TCP funnel).** TCP-проброс с публичного порта VPS на сервис в оверлее: `{"name":"jellyfin","listen_port":8096,"target":"nas.kai:8096"}` — хаб слушает порт и форвардит. Управление в UI или через `POST /v1/admin/publishes`.
- **Ротация WG-ключей.** `kai-agent up --rekey-days 30` — авторотация на живом устройстве; `kai-agent rekey` — офлайн. Прерванная ротация самолечится (агент ре-ассертит ключ при старте).
- **Network lock** (аналог tailnet lock). `home-kai lock init` создаёт ed25519-ключ **только на админской машине** (`~/.config/kai/lock.key` — забэкапь!), `home-kai lock sign` подписывает привязки (wg-ключ, overlay-IP) всех устройств. Агенты пинят ключ и отбрасывают неподписанных пиров: скомпрометированный координатор не может подсунуть своего. Новые устройства и ротации ключей требуют `home-kai lock sign`. `home-kai lock status` / `home-kai lock disable`.
- **ACL-политики.** Узлам и static peers назначаются теги; политика `src-теги → dst-теги, протокол, порты` разрешает трафик. Как только появляется первая включённая политика — оверлей работает по принципу «запрещено всё, кроме явно разрешённого». Enforcement двухуровневый: Linux-агенты ставят цепочку `KAI-FILTER` на входе `kai0` (свой входящий трафик), а хаб и subnet-роутеры дополнительно фильтруют **пересылаемый** трафик цепочкой `KAI-FORWARD` — так под ACL попадают и static peers (телефоны), и LAN-подсети за роутером (подсеть наследует теги анонсирующего узла). Узлы без iptables (macOS) при включённом ACL лишаются прямых p2p-путей: их трафик принудительно идёт через хаб, где и фильтруется. Управление в UI («Добавить политику», кнопка «теги») или `home-kai policy` / `home-kai node tag`.
- **Peer approval.** С `require_approval = true` в конфиге новый узел висит без доступа (никого не видит и невидим другим), пока админ не одобрит его в UI или через `home-kai node approve <id>`.
- **Журнал событий.** Координатор пишет ключевые действия (enroll/approve/routes/policy/publish/lock/…) в SQLite; смотреть в панели (карточка «Журнал»), через `home-kai events` или `GET /v1/admin/events`. Опциональный `event_webhook` в конфиге шлёт JSON-POST на каждое событие (мост в SIEM/чат).
- **`/metrics`** — Prometheus-метрики (admin bearer): узлы total/online/pending, публикации, политики, версия netmap, сессии, lock.

## Адресация и доступ

- Оверлей по умолчанию `100.87.0.0/16`; хаб получает `100.87.0.1` (диапазон меняется в `overlay_cidr`).
- Admin-токен печатает `kai-coordinator gen-admin-token` — сохрани его (например в `/root/kai-admin-token.txt`, `chmod 600`) для CLI/панели; в конфиг кладётся только его hash.
- Отпечаток TLS координатора — в его логе: `journalctl -u kai-coordinator | grep fingerprint`; нужен агентам при подключении (пиннинг).

## Web UI

**`https://vpn.example.com:8444/ui`** — панель управления: устройства с online-статусом (теги, одобрение, анонсированные подсети), enroll-токены (готовая join-команда), static peers с QR/конфигом и тумблером полного туннеля, публикации сервисов, ACL-политики, индикатор network lock и журнал последних событий. Страница встроена в бинарь координатора, отдельного фронтенда нет.

- Вход по admin-токену; он обменивается на HttpOnly session-cookie (30 дней) и **в браузере не хранится** — сессии живут в памяти координатора, рестарт разлогинивает.
- Порт 8444 — отдельный листенер с **Let's Encrypt сертификатом**: на домен (`vpn.example.com`, обычный 90-дневный — удобно вместе с секцией `dns`) либо на голый IP (профиль `shortlived`, 160 ч), если домена нет. certbot на VPS продлевает по таймеру, deploy-hook кладёт файлы в `/etc/kai/ui-tls/`, координатор перечитывает их с диска на лету — рестарт (и разлогин) не нужен.
- `:8443/ui` тоже работает — это листенер агентов с self-signed сертификатом (пиннинг отпечатка, LE его не заменяет: отпечаток LE-серта ротировался бы каждые 6 дней); в браузере там будет предупреждение — это fallback на случай проблем с LE.

## Быстрые команды

```sh
# локально на любом узле (без токенов — через unix socket агента;
# сокет 0660 root:kai — либо sudo, либо groupadd kai && usermod -aG kai $USER)
home-kai status                        # пиры: direct/relay, handshake, rx/tx
home-kai ping nas                      # резолв имени + путь + ping
home-kai agent down                    # выключить локальный kai-agent (launchd/systemd, спросит sudo);
home-kai agent up|status               # например, чтобы пустить 100.87/16 через другой туннель

# админский доступ: токен лежит в sec, login проверяет его о координатор и
# сохраняет url, отпечаток и ссылку token_ref в ~/.config/kai/admin.json (0600),
# сам токен в файл не попадает. Отпечаток печатает координатор на старте
# (journalctl -u kai-coordinator | grep fingerprint).
home-kai login --url https://vpn.example.com:8443 --fingerprint <sha256> --token-ref home-kai/KAI_ADMIN_TOKEN
home-kai doctor                             # настройки, источник токена (маской), доступ к координатору
home-kai node list
home-kai token create --name <имя>          # токен + join-команда
home-kai node delete <node_id>
home-kai node routes <node_id> --enable 192.168.1.0/24
home-kai node approve <node_id>             # peer approval
home-kai node tag <node_id> --tags web,prod
home-kai policy create web-ssh --from admin --to web --proto tcp --ports 22
home-kai peer create iphone [--full]        # QR; --full = exit node
home-kai peer tag <peer_id> --tags phones   # теги для ACL (home-kai peer list — id)
home-kai events                             # журнал
home-kai lock init && home-kai lock sign    # network lock (ed25519-ключ остаётся на этой машине)
home-kai logout                             # забыть сохранённые креды

# подключение нового узла (Linux/macOS, root)
sudo kai-agent up --coordinator https://vpn.example.com:8443 --token ... --fingerprint ...
# полезные флаги: --advertise-routes CIDR,CIDR  --rekey-days N  --no-hosts
```

> Завести токен в sec: `ssh root@<vps> 'awk "/admin token:/ {print \$3}" /root/kai-admin-token.txt' | sec set home-kai/KAI_ADMIN_TOKEN --stdin`. Токен ищется по порядку: `$KAI_ADMIN_TOKEN` → `sec get <token_ref>` → поле `token` в `admin.json` (так сохранял старый `home-kai login` без `--token-ref`; `doctor` о нём предупреждает). Переменные `KAI_URL`, `KAI_FINGERPRINT`, `KAI_TOKEN_REF` перекрывают поля файла по одному, путь к файлу меняет `$HOME_KAI_CONFIG`. Отпечаток обязателен всегда — TLS-пиннинг не отключается, поэтому токен не уйдёт на чужой адрес.
>
> Вывод по умолчанию текстовый; `--json` на любой команде отдаёт конверт `{v, command, exit, data, warning, error}` в stdout, отказы тоже. Коды выхода: 0 — сделано, 1 — ответ есть, результата нет (ping без ответов, служба не поднялась, lock не инициализирован), 2 — аргументы, настройки или токен, 3 — не найдено, 4 — координатор не ответил в срок.

## Публичный HTTPS через хаб

С компьютера с запущенным HTTP-сервисом и подключённым `kai-agent`:

```sh
home-kai publish demo --port 3477
home-kai publish list --json
home-kai publish remove demo
```

Первая команда открывает сервис в интернете по адресу вроде `https://demo.play.example.org`. Работает и WebSocket. Доступ без VPN, авторизация остаётся на приложении. Хаб должен видеть HTTP-порт на адресе узла в home-kai. Привязки только к `127.0.0.1` недостаточно. Публикация живёт до удаления, а сервис должен оставаться запущенным на исходной машине.

Повтор с той же целью проверяет HTTPS и возвращает `changed: false`. Другую цель под занятым именем CLI отклоняет. Список и удаление работают и при выключенном локальном агенте. TCP-пробросы из панели и ручные маршруты Traefik управляются отдельно.

### Разовая настройка

1. Установи одинаковую версию `home-kai` на компьютере и на Linux-хабе. Для публикации используется SSH, административный токен координатора не нужен. Рядом с `admin.json` создай `publish.json` со значением `{"ssh":"my-hub"}` или задай `KAI_PUBLISH_SSH`. Переменная имеет приоритет. Нужен вход без запроса пароля. На хабе этому пользователю необходим доступ к сокету агента и к файлу динамических правил Traefik.
2. Направь DNS-запись `*.play.example.org` на публичный IP хаба. Настрой Traefik с входом HTTPS на 443, автоматической выдачей сертификатов для новых имён и файловым провайдером с `watch: true`. В общем YAML нужны непустые блоки `http.routers`, `http.middlewares` и `http.services`. Оставь ключи с префиксами `home-kai-web-` и `home-kai-header-` под управление CLI.
3. На хабе запиши настройки в `/etc/kai/publish.json`. Укажи путь на хосте и имена из статической конфигурации Traefik.

```json
{
  "domain": "play.example.org",
  "file": "/etc/traefik/dynamic.yml",
  "entrypoint": "websecure",
  "resolver": "letsencrypt",
  "hosts": {"legacy": "legacy.example.org"}
}
```

Необязательное поле `hosts` закрепляет отдельные имена вне общей зоны. Для них DNS должен уже вести на хаб. CLI проверяет HTTP с хаба и ждёт до 35 секунд, пока по HTTPS ответит созданный маршрут. При неудаче CLI пытается вернуть прежний файл. Если SSH оборвался, сверь результат через `home-kai publish list`.

## Разработка

```sh
just build          # сборка под текущую платформу в ./bin
just build-linux    # кросс-компиляция под VPS (linux/amd64)
just test           # go vet + go test
just provision-vps  # первичная установка юнитов/sysctl на VPS
just deploy-vps     # заливка бинарей + рестарт сервисов
```

Раскладка кода: `cmd/*` — три бинаря; `internal/coordinator` — control plane (store/ipam/netmap/dns); `internal/agent` — демон узла (`wgdev` — платформенный слой WireGuard: netlink+wgctrl на Linux, embedded wireguard-go на macOS); `internal/api` — типы протокола; `deploy/` — systemd/launchd/sysctl.

## Конфиг координатора (`/etc/kai/coordinator.toml`)

```toml
listen           = ":8443"
public_url       = "https://vpn.example.com:8443"
hub_endpoint     = "vpn.example.com:51820"
overlay_cidr     = "100.87.0.0/16"
data_dir         = "/var/lib/kai"
admin_token_hash = "<kai-coordinator gen-admin-token>"

[dns]                        # опционально: DNS-имена устройств {16random}.{domain}
provider = "timeweb"
token    = "<jwt из панели timeweb → API и Terraform>"
zone     = "example.com"     # зона, делегированная на NS Timeweb
domain   = "kai.example.com" # суффикс имён устройств (по умолчанию = zone)

[ui]                         # опционально: листенер для браузера с доверенным сертом
listen    = ":8444"
cert_file = "/etc/kai/ui-tls/fullchain.pem"  # LE-серт на IP, hot-reload при обновлении
key_file  = "/etc/kai/ui-tls/privkey.pem"

require_approval = false     # true → новые узлы ждут одобрения (home-kai node approve / кнопка в UI)
event_webhook    = ""        # URL: POST JSON на каждое событие журнала (SIEM/чат)
reserved_ports   = []        # доп. порты этого хоста, запрещённые для публикаций (напр. [9443, 10050])
```

## Статус и лицензия

Личный проект, который дорос до рабочего инструмента: M1–M5 реализованы и обкатаны на живой сети (VPS-хаб + узлы Linux/macOS). Не рассчитан на прод в организации — для этого есть Headscale/NetBird/Tailscale. Лицензия — **[MIT](LICENSE)**, PR и issue welcome.

Английский README и бинарные релизы пока не сделаны — гайд и код на русском/английском вперемешку (комментарии в коде — английские). Если проект окажется полезен кому-то ещё, добавлю.
