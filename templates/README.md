# Шаблоны

Это исходные заготовки, не готовая конфигурация сервера. Маркеры `__UPPER_CASE__` нужно заменить. Файлы `.in` нельзя передавать сервисам до замены всех маркеров.

`__CLIENT_DOMAIN__` - `connect.example.com`, Endpoint AWG; `__MSK_DOMAIN__` - `msk.example.com`, HTTPS relay. Не подменять их именем панели. Inventory - справочник для ручной настройки, автоматического renderer в комплекте нет.

Ветки FI/NL собираются отдельно. Значения из [inventory.example.json](inventory.example.json) - документационные примеры. Секреты в inventory не хранить; внести их в результирующие root-only файлы или в свой секретный backend. Не коммитить результаты рендеринга.

## Порядок

1. Скопировать только нужные шаблоны в закрытый рабочий каталог, `umask 077`.
2. Заменить адреса/имена/теги/порты по своей инвентаризации. Для ключей и token использовать только вновь созданные значения.
3. Проверить отсутствие `__[A-Z0-9_]+__` в результатах. Не печатать совпавшие строки секретных конфигураций в общий лог.
4. Проверить JSON/YAML, затем конфигурацию самим сервисом: `nginx -t`, `caddy validate`, `systemd-analyze verify`, `docker compose config --quiet`.
5. Сохранить backup действующего файла и понятную команду отката. Только затем установить файл и выполнить нужный reload/start.

Для проверки структуры исходных шаблонов без серверов:

```bash
python3 tools/check_templates.py
```

Скрипт подставляет фиктивные значения **в памяти**. Он не валидирует реальное владение ключами, сертификаты, синтаксис Nginx или работоспособность выбранной версии Xray.

## Список

| Файл | Куда / как применять |
|---|---|
| `nginx/acme-http.conf.in` | HTTP ACME-webroot перед выдачей LE |
| `nginx/websocket-map.conf` | Один раз в Nginx `http` на каждом узле |
| `nginx/msk-https.conf.in` | Российский HTTPS frontend: relay и панель |
| `nginx/exit-panel-https.conf.in` | Панель одного выхода; копия для каждого узла |
| `nginx/subscription-location.conf.in` | Внутри server российского узла; один точный секретный URL |
| `caddy/panel.Caddyfile.in` | Альтернативный frontend панели, не вместе с Nginx на том же сокете |
| `chisel/auth.json.in` | `/etc/vpn-relay/<branch>/auth.json`, `0600` |
| `chisel/client.env.in` | `/etc/vpn-relay/client.env` на выходе, `0600` |
| `systemd/relay-server.service.in` | Узел РФ, отдельный unit на ветку |
| `systemd/relay-client.service.in` | Выход, один unit на узел |
| `adguard/compose.yaml` | `/opt/vpn-adguard/compose.yaml`, FI/NL |
| `adguard/AdGuardHome.yaml.in` | `/opt/vpn-adguard/conf/AdGuardHome.yaml`, `0600` |
| `xray/exit-inbound.json.in` | Данные одного VLESS inbound в панели выхода |
| `xray/exit-outbounds.json` | Добавить в массив outbounds выхода |
| `xray/exit-rules.json.in` | Добавить перед общими правилами выхода |
| `xray/msk-outbound.json.in` | Данные одного outbound российского узла, разные credentials FI/NL |
| `xray/msk-direct.json` | Добавить один раз в outbounds российского узла |
| `xray/msk-rules.json` | Доменные исключения и catch-all для обеих AWG-веток |
| `xray/logging.json` | Значение объекта `log`, не весь Xray template |
| `client/awg.conf.in` | Объяснение структуры; реальный экспорт брать в панели |
| `client/amnezia-container.json.in` | Логическая структура native-контейнера; см. ниже |
| `client/incy-subscription.json.in` | Два INCY-профиля; config - base64url INI |
| `security/sshd-jail.local.in` | Пример Fail2ban-политики; backend/action зависят от хоста |
| `security/fail2ban.local` | Срок хранения БД Fail2ban; отдельный файл конфигурации daemon |

### Составные значения

`__LAST_CONFIG_JSON_STRING__` в Amnezia-шаблоне - **полный JSON string literal**, включая внешние кавычки и escaping. Его следует получить через `json.dumps(json.dumps(last_config, ensure_ascii=False), ensure_ascii=False)`, а не вручную экранировать private key/INI. Это значение не равно `base64` и не равно вложенному JSON-объекту.

`__OBFUSCATION_FIELDS_FROM_PANEL__` в INI - весь блок полей из штатного экспорта, без преобразования регистра и типов. Пример не задаёт рабочие H/J/S/I и не подменяет их нулями.

`__RELAY_AUTH_USER__` / `__RELAY_AUTH_PASSWORD__` должны быть безопасны для JSON и `EnvironmentFile`. Использовать короткий буквенно-цифровой username и случайный base64url password без пробелов, кавычек, двоеточий и переводов строк. Права auth/env - `0600`.

`__REVERSE_PORT_REGEX__` - десятичный локальный порт без regex-метасимволов: 14444 или 14445. `__CHISEL_FINGERPRINT__` - публичный fingerprint **соответствующего** listener, не TLS fingerprint Nginx.

В выходном inbound `__REALITY_PRIVATE_KEY__` - private key REALITY. В российском outbound `__REALITY_PUBLIC_KEY__` - соответствующий public key. Клиентский AWG private key не имеет к этой паре отношения.

## Что не входит

- Массовый установщик, сброс firewall, автоматическая миграция действующей базы.
- Готовые peer key, API tokens, passwords и подписки.
- Полный Xray runtime: служебные настройки генерирует панель.
- Универсальный экспортёр для любой версии AmneziaVPN/INCY/Keenetic.
- Автоматическое удаление старых узлов и полный log-retention workaround через `chattr`.

Эти операции зависят от состояния хоста. Для них в runbook есть условия, проверки и ограничения, но не безусловные команды «выполнить всё».
