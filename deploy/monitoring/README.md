# HomeKai в Grafana

На хабе `home-kai-metrics.timer` раз в 15 секунд запускает сборщик от пользователя `kai`. Адрес VictoriaMetrics берётся через Docker из сети `vpn` контейнера `vmetrics`. Сборщик пишет Prometheus-метрики напрямую в локальный `/vm/api/v1/import/prometheus`. Сбор не требует административного токена HomeKai.

- Интерфейсы `kai0` и `kaikt0` дают число байт на входе и выходе хаба. При пересылке между двумя устройствами пакет учитывается в обоих направлениях. Прямые соединения минуют хаб.
- Счётчики WireGuard по устройствам читаются через `home-kai status --json` и могут сбрасываться при пересоздании пира. KKTun считает байты IP-пакетов при записи в TUN и отправке клиенту. Счётчики KKTun сохраняются при переподключении того же узла до перезапуска координатора.
- Очередь хаба вмещает 384 пакета на сессию. График показывает наибольшую глубину среди сессий, пик с прошлого локального опроса и сбросы при переполнении. Эти метрики не включают очередь на клиенте. Запрос к внешнему `/metrics` с административным токеном не сбрасывает пик.
- `KAI_METRICS_SOCKET` по умолчанию не задан. Файл `metrics.conf` включает доступ только к `/metrics` через Unix-сокет внутри каталога с правами 0700. История по периодам начинается с первых двух точек. Накопительные показатели могут включать трафик до начала сбора.

## Установка на хабе

Нужны обновлённый `kai-coordinator`, работающий агент с локальным сокетом, Python 3, curl, Docker и Grafana с источником `vmetrics`. Команды выполняются из корня проекта от root. Перезапуск координатора переподключает сессии KKTun.

```sh
install -Dm644 deploy/monitoring/collect.py /usr/local/lib/home-kai/collect.py
install -Dm644 deploy/systemd/kai-coordinator.service.d/metrics.conf /etc/systemd/system/kai-coordinator.service.d/metrics.conf
install -m644 deploy/systemd/home-kai-metrics.* /etc/systemd/system/
systemctl daemon-reload
systemctl restart kai-coordinator
systemctl enable --now home-kai-metrics.timer
systemctl start home-kai-metrics.service
install -m644 deploy/monitoring/home-kai.json /app/monitoring/grafana/dashboards/home-kai.json
```

Grafana подхватывает файл в течение минуты. [Открыть дашборд](https://m.backend.kaidstor.ru/grafana/d/home-kai/homekai). Для диагностики проверьте `journalctl -u home-kai-metrics.service` и возраст последней точки в VictoriaMetrics через `time() - timestamp(kai_kktun_queue_capacity)`. При ошибке импорта пропущенный пик не восстанавливается. Суммарные счётчики сохраняются до сброса на источнике.
