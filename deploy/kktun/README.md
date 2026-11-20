# KKTun для одного статического пира HomeKai

Служба на статическом узле передаёт UDP WireGuard через KKTun на хаб. Адреса оверлея, ключи WireGuard и маршруты задаёт обычный конфиг `wg-quick`. Можно начать с одной пары узлов.

На хабе нужен `kktun-server` с поддержкой передачи UDP. На статическом узле нужен `kktun-udp-link` из `kktun-rust` репозитория Xray. Установите бинарники в `/usr/local/libexec` под именами из двух unit-файлов. Рядом с клиентом установите исполняемый `home-kai-kktun-peer`.

## Хаб

- Для HTTP/2 задайте в `/etc/home-kai-kktun/server.env` переменную `H2_LISTEN` с внешним IPv4 хаба и портом, например `51821`. Строка `QUIC_LISTEN=` отключает QUIC. Для работы через QUIC задайте внешний адрес и порт в `QUIC_LISTEN`, а в `H2_LISTEN` укажите `127.0.0.1:51821`.
- `token`, `tls.key` и `tls.crt` берутся из sec. В `targets` укажите один адрес назначения, например `100.87.0.1:51820`. В `egress.json` разрешите тот же IP и порт с `"network": "udp"`, `"action": "direct"` и `"allowPrivate": true`. Адрес WireGuard самого хаба доставляется через локальную таблицу Linux.
- В drop-in службы задайте `IPAddressDeny=any` и разрешите внешний IP статического узла, loopback и собственный адрес хаба в оверлее через `IPAddressAllow`.

## Статический узел

В `/etc/home-kai-kktun/hops.json` задайте KKTun hop с `"Transport": "h2"` для HTTP/2 или `"Transport": "quic"` для QUIC. Укажите внешний адрес и порт выбранного транспорта, имя TLS, отпечаток сертификата и токен. Дайте доступ к конфигурациям обеих сторон только root. Пример `/etc/home-kai-kktun/link.env`

```ini
WG_INTERFACE=kai0
OVERLAY_HUB=100.87.0.1
LINK_LISTEN=127.0.0.1:51821
WG_TARGET=100.87.0.1:51820
```

При старте клиент получает текущий порт WireGuard из ядра. После подтверждения UDP-канала хабом служба переключает только выбранного пира и проверяет связь через его интерфейс. При ошибке запуска или остановке она возвращает исходный Endpoint из `/etc/wireguard/kai0.conf`. Потеряв сессию, клиент запускается повторно через systemd.

Для постоянного включения выполните `systemctl enable --now home-kai-kktun-server` на хабе, затем `systemctl enable --now home-kai-kktun-client` на статическом узле. Для возврата используйте `systemctl disable --now home-kai-kktun-client` на статическом узле. Сверьте `wg show kai0 endpoints` на обеих сторонах и выполните запрос к сервису по его обычному адресу в HomeKai.
