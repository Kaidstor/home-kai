# Управление существующей сетью

## Subnet router

Узел анонсирует LAN (`kai-agent up --advertise-routes 192.168.1.0/24`), в netmap подсеть попадает только после `home-kai node routes <node_id> --enable 192.168.1.0/24`. Начальный enroll и существующий узел различать: повторный enroll ради смены маршрута не нужен.

## ACL

На хабе с KKTun IP правила старого фильтра действуют только на kai0. При первой включённой политике шлюз kaikt0 откажет новым соединениям и закроет активные. Перед изменением оценить, кто потеряет доступ, и согласовать переход. Отключать политики для обхода отказа нельзя.

Сначала теги (`node tag`, `peer tag`), потом `policy create`. Первая же включённая политика переводит сеть в режим «запрещено всё, кроме явно разрешённого»: до включения проверить, что нужные пары тегов покрыты. Enforcement на Linux-агентах и хабе (iptables `KAI-FILTER`/`KAI-FORWARD`); macOS при ACL теряет прямые p2p-пути и ходит через хаб.

## Network lock

`lock init` создаёт ключ — предложить забэкапить `~/.config/kai/lock.key` на админской машине; затем `lock sign`. После нового устройства или ротации WG-ключей снова `lock sign`. Проверять `lock status`; выключение lock использовать только в рамках задачи пользователя.

## Диагностика

`home-kai status` — путь до каждого пира (`direct` — p2p, `relay` — через хаб), handshake, трафик; `home-kai ping <имя>` — резолв, путь и три пинга (код 1 — не ответил). Эти команды требуют локального kai-agent; на статическом Linux-пире использовать [проверки WireGuard](linux-wireguard.md).

Data plane живёт без координатора: туннели работают на закэшированном netmap. Отказ сетевой команды — `home-kai doctor`: там видно, чего не хватает — настроек, токена или ответа координатора. Код 4 у изменяющей команды требует сверки результата списком до повторного запуска.

## Перенацелить узел на другой координатор

`--coordinator` действует лишь на первом запуске: при существующем `/var/lib/kai-agent/state.json` `kai-agent up` печатает `already enrolled — ignoring --coordinator/--token` и ходит на старый адрес. После резервной копии поправить `coordinator_url` в `state.json` и перезапустить службу — root на каждом узле. На Linux — `systemctl restart kai-agent`.

На macOS сначала найти установленный plist kai-agent в `/Library/LaunchDaemons/` и прочитать его `Label` через `plutil -p`: имя службы зависит от установки. Например, на mac-kate plist `/Library/LaunchDaemons/dev.kai.agent.plist` содержит `Label = dev.kai.agent`. Затем выполнить `launchctl kickstart -k system/<фактический Label>` и проверить службу и туннель. Не подставлять `com.kaidstor.kai-agent` без проверки установленного plist.

## Переезд координатора на другой хост

Отпечаток пиннится только по SHA-256 сертификата, hostname и IP не проверяются. Перенести `coordinator.crt`/`coordinator.key` вместе с `data_dir` — и re-enroll не нужен, узлам меняется только `coordinator_url`; без переноса серта каждому узлу нужны новый URL и новый отпечаток. `public_url` и `hub_endpoint` принимают hostname: с доменом вместо голого IP переезд — правка одной A-записи. Статическим пирам обновить сохранённый конфиг отдельно, если меняется Endpoint или ключ хаба.

`reserved_ports` собирается под соседей конкретного хоста (встроенно заняты 22/53/80/443/8443/8444/51820): перечисли порты соседних сервисов, чтобы TCP-проброс в панели не занял их. HTTPS-команда `home-kai publish` использует существующий вход Traefik.

## LE-сертификат для UI (:8444)

Deploy-хук не срабатывает на первичном выпуске: `certbot certonly` только кладёт файлы в `/etc/letsencrypt/live/<domain>/`, хуки `renewal-hooks/deploy/` идут при renew. После первого выпуска прогнать хук руками: `sudo env RENEWED_LINEAGE=/etc/letsencrypt/live/<domain> /etc/letsencrypt/renewal-hooks/deploy/kai-ui.sh`. Renew проверить `certbot renew --dry-run --cert-name <domain>` (нужен свободный :80 для standalone).
