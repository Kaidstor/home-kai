---
name: home-kai
description: Управление оверлей-сетью home-kai (self-hosted аналог Tailscale на WireGuard) через админский CLI `home-kai` — enroll-токены, узлы и subnet-маршруты, static peers с QR (телефоны, роутеры), ACL-политики по тегам, network lock, журнал событий, диагностика status/ping, включение и выключение локального kai-agent. Использовать когда просят добавить устройство в оверлей или VPN kai, выпустить enroll-токен, одобрить узел, включить подсеть, сделать QR-конфиг для телефона, настроить ACL или теги, подписать network lock, проверить связь с пиром (direct/relay), выключить или поднять kai-agent на этой машине, а также когда home-kai отвечает отказом (нет токена, координатор отверг токен, не совпал отпечаток) — начинать с `home-kai doctor`.
allowed-tools: Bash(home-kai:*)
metadata:
  author: kaidstor
---

# home-kai

Команды двух видов:

- **Эта машина** (`status`, `ping`, `agent`) — ходят в unix-сокет локального `kai-agent`, токен не нужен. Сокет `0660 root:kai`: без группы `kai` нужен sudo (отказ — `kind: auth`).
- **Сеть** (всё остальное) — admin API координатора. Настройки и источник токена — в справке ниже; что подставилось на самом деле, показывает `home-kai doctor` (токен — маской).

Агенту — `--json`: конверт в stdout, и отказ тоже, код дублируется в поле `exit`. Текст по умолчанию — для человека.

## Безопасность

- Admin-токен — секрет. В чат, логи и argv не выводить; его место — sec, в `admin.json` только ссылка `token_ref`. Если `doctor` предупреждает о токене открытым текстом — предложить перелогиниться с `--token-ref`.
- `~/.config/kai/lock.key` (ключ network lock) живёт только на админской машине: не копировать и не показывать.
- `token create` и `peer create` печатают одноразовый enroll-токен и приватный ключ static peer — это и есть результат команды, но в чат их пересказывать только по просьбе.

## Сценарии

**Новый узел (Linux/macOS).** `home-kai token create --name <имя>` — имя задать сразу: переименовать узел нельзя, только `node delete` и повторный enroll (новый id, новый IP, снова `lock sign`). Имя фиксируется в момент enroll: `--name` из токена, а при пустом — hostname узла; эндпоинта смены имени в admin API нет. На узле под root выполнить напечатанную join-команду (флаги `--advertise-routes`, `--rekey-days`, `--no-hosts`). При `require_approval = true` узел висит без доступа до `node approve <node_id>`; при включённом network lock он не заработает до `lock sign`.

**Телефон или роутер.** `home-kai peer create iphone --png iphone.png` — QR для официального клиента WireGuard, `--full` — весь трафик через хаб. Имена `*.kai` на static peer работают через DNS хаба, прописанный в конфиге.

**Subnet router.** Узел анонсирует LAN (`kai-agent up --advertise-routes 192.168.1.0/24`), в netmap подсеть попадает только после `home-kai node routes <node_id> --enable 192.168.1.0/24`.

**ACL.** Сначала теги (`node tag`, `peer tag`), потом `policy create`. Первая же включённая политика переводит сеть в режим «запрещено всё, кроме явно разрешённого»: до включения проверить, что нужные пары тегов покрыты. Enforcement на Linux-агентах и хабе (iptables `KAI-FILTER`/`KAI-FORWARD`); macOS при ACL теряет прямые p2p-пути и ходит через хаб.

**Network lock.** `lock init` создаёт ключ — сразу предложить забэкапить `~/.config/kai/lock.key`; затем `lock sign`. После нового устройства или ротации WG-ключей — снова `lock sign`. Откат — `lock disable`.

**Диагностика.** `home-kai status` — путь до каждого пира (`direct` — p2p, `relay` — через хаб), handshake, трафик; `home-kai ping <имя>` — резолв, путь и три пинга (код 1 — не ответил). Data plane живёт без координатора: он лежит — туннели работают на закэшированном netmap. Отказ сетевой команды — `home-kai doctor`: там видно, чего не хватает — настроек, токена или ответа координатора.

**Выключить оверлей на этой машине** (например, чтобы 100.87/16 шла через другой туннель) — `home-kai agent down`, вернуть — `agent up`. Обе перезапускаются через sudo; без терминала и без закэшированного sudo отказ `kind: auth` — попросить пользователя выполнить команду самому.

**Перенацелить узел на другой координатор — только через `state.json`.** `--coordinator` действует лишь на первом запуске: при существующем `/var/lib/kai-agent/state.json` `kai-agent up` печатает `already enrolled — ignoring --coordinator/--token` и ходит на старый адрес. Поправить поле `coordinator_url` в `state.json` и перезапустить службу (`systemctl restart kai-agent`, на macOS `launchctl kickstart -k system/com.kaidstor.kai-agent`) — root на каждом узле.

**Переезд координатора на другой хост.** Отпечаток пиннится только по SHA-256 сертификата, hostname и IP не проверяются. Перенести `coordinator.crt`/`coordinator.key` вместе с `data_dir` — и re-enroll не нужен, узлам меняется только `coordinator_url`; без переноса серта каждому узлу нужен и новый URL, и новый отпечаток. `public_url` и `hub_endpoint` принимают hostname: с доменом вместо голого IP переезд — правка одной A-записи. `reserved_ports` собирается под соседей конкретного хоста (встроенно заняты 22/53/80/443/8443/8444/51820): порты соседних сервисов не дописаны — `publish` разрешит занять уже занятый порт; на новом хосте список пересобрать.

**LE-серт для UI (:8444): deploy-хук не срабатывает на первичном выпуске.** `certbot certonly` только кладёт файлы в `/etc/letsencrypt/live/<domain>/`, хуки `renewal-hooks/deploy/` идут лишь при renew. После первого выпуска прогнать хук руками: `sudo env RENEWED_LINEAGE=/etc/letsencrypt/live/<domain> /etc/letsencrypt/renewal-hooks/deploy/kai-ui.sh`. Renew проверить `certbot renew --dry-run --cert-name <domain>` (нужен свободный :80 для standalone).

Оверлей по умолчанию `100.87.0.0/16`, хаб `100.87.0.1`, имена устройств `<имя>.kai`. Web UI с тем же набором действий — `https://<хаб>:8444/ui`. Подробный гайд — `docs/tutor.html` в репозитории home-kai.

## Справка

!`home-kai --help`
