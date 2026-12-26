# Отчёт проверки VPN-конфигов

**Обновлено:** `2026-12-26 12:15:54 UTC`
**Двухэтапный РФ-фильтр (`ru-pool`):** Активен (возраст 0.0ч, 276 нод, 128КБ анти-ТСПУ)

## Сводка
- Уникальных валидных собрано: **276**
- Проверено через Xray-core: **274**
- Живых серверов: **241**

## Категории подписок (`output/`)
| Файл | Описание | Кол-во |
|---|---|---|
| `output/all.txt` | Всё сразу (микс без дублей) | 56 |
| `output/auto.json` | Автовыбор 1 кнопкой (Happ JSON • Универсал + RU-Direct) | 15 |
| `output/universal.txt` | Универсал (все сервисы сразу) | 11 |
| `output/games.txt` | Для игр (UDP 0% потерь + Европа + Discord) | 26 |
| `output/youtube.txt` | YouTube (без бот-чека) | 58 |
| `output/ai.txt` | Нейросети (Gemini + ChatGPT) | 15 |
| `output/socials.txt` | Соцсети (IG / DC / Twitch) | 64 |
| `output/whitelist.txt` | Белые списки (проверенные) | 62 |
| `output/whitelist_unverified.txt` | Белые списки (резерв РФ-вход) | 25 |

## Состав `all.txt` по блокам
`[Универсал]`: 7, `[Игры]`: 12, `[YT]`: 12, `[AI]`: 4, `[Social]`: 10, `[WL]`: 8, `[DE]`: 1, `[NL]`: 0, `[PL]`: 0, `[FI]`: 0, `[FR]`: 2, `[US]`: 0

## Доступность сервисов среди живых нод
| Сервис | Прошли проверку |
|---|---|
| youtube | 212 |
| gemini | 88 |
| chatgpt | 225 |
| instagram | 146 |
| discord | 210 |
| twitch | 230 |
| discord_ws | 218 |
| udp_ok | 227 |
| udp_lossless | 222 |

## Распределение по странам (реальный Exit IP)
| Страна | Код | Живых | Файл подписки |
|---|---|---|---|
| 🇺🇸 США | `US` | 104 | `output/countries/us.txt` |
| 🇳🇱 Нидерланды | `NL` | 32 | `output/countries/nl.txt` |
| 🇩🇪 Германия | `DE` | 27 | `output/countries/de.txt` |
| 🇫🇷 Франция | `FR` | 16 | `output/countries/fr.txt` |
| 🇵🇱 Польша | `PL` | 13 | `output/countries/pl.txt` |
| 🇨🇦 Канада | `CA` | 10 | — |
| 🇧🇷 BR | `BR` | 7 | — |
| 🇪🇸 Испания | `ES` | 5 | — |
| 🇬🇧 Великобритания | `GB` | 5 | `output/countries/gb.txt` |
| 🇸🇬 Сингапур | `SG` | 3 | `output/countries/sg.txt` |
| 🇸🇪 Швеция | `SE` | 2 | `output/countries/se.txt` |
| 🇧🇬 Болгария | `BG` | 2 | `output/countries/bg.txt` |
| 🇨🇴 CO | `CO` | 2 | — |
| 🇦🇷 AR | `AR` | 2 | — |
| 🇵🇪 PE | `PE` | 2 | — |
| 🇱🇹 Литва | `LT` | 1 | `output/countries/lt.txt` |
| 🇫🇮 Финляндия | `FI` | 1 | `output/countries/fi.txt` |
| 🇪🇪 Эстония | `EE` | 1 | `output/countries/ee.txt` |
| 🇷🇺 Россия | `RU` | 1 | — |
| 🇩🇰 DK | `DK` | 1 | — |
| 🇨🇱 CL | `CL` | 1 | — |
| 🌐 XX | `XX` | 1 | — |
| 🇹🇭 TH | `TH` | 1 | — |
| 🇳🇬 NG | `NG` | 1 | — |

## Транспорты среди живых
| Транспорт | Кол-во |
|---|---|
| Reality | 200 |
| XHTTP-Reality | 18 |
| Hy2 | 17 |
| gRPC-Reality | 6 |

## Рейтинг источников (сейчас и среднее за 7 дней — 67 прогонов)
| Источник | Сейчас (жив / all.txt) | Ср. живых (7д) | Ср. Универсал (7д) | Ср. WL (7д) | Ср. в all.txt (7д) | Статус |
|---|---|---|---|---|---|---|
| `rjsxrd_bypass_all` | 214 / 44 | 154.4 | 11.8 | 148.8 | 38.9 | 🟢 Топ |
| `nikita29a_mirror1` | 69 / 39 | 62.8 | 7.6 | 35.7 | 20.6 | 🟢 Топ |
| `argh94_proxies` | 16 / 13 | 14.5 | 2.9 | 8.3 | 9.5 | 🟢 Топ |
| `daily_free_vpn` | 19 / 12 | 12.8 | 4.9 | 8.7 | 8.1 | 🟢 Топ |
| `wuqb2i4f_toolkit` | 5 / 4 | 7.9 | 2.9 | 4.4 | 5.5 | 🟢 Топ |
| `igareck_vless_rus` | 0 / 0 | 14.4 | 0.5 | 8.6 | 4.3 | 🟢 Топ |
| `subzio_hysteria2` | 9 / 8 | 4.1 | 1.2 | 3.8 | 3.5 | 🟢 Топ |
| `shatakvpn_vless` | 6 / 4 | 5.7 | 1.5 | 3.5 | 3.4 | 🟢 Топ |
| `subzio_xhttp` | 12 / 2 | 15.9 | 0.6 | 10.1 | 3.1 | 🟢 Топ |
| `wlunlocker_vpn2` | 7 / 6 | 3.3 | 1.2 | 2.9 | 2.9 | 🟡 Норм |
| `aviamasters_verified` | 5 / 3 | 5.2 | 0.6 | 3.1 | 2.6 | 🟡 Норм |
| `igareck_vless_mobile` | 0 / 0 | 4.3 | 0.1 | 2.5 | 1.8 | 🟡 Норм |
| `acymz_autovpn` | 3 / 3 | 2.4 | 0.3 | 1.9 | 1.7 | 🟡 Норм |
| `zieng2_lite` | 1 / 0 | 2.4 | 0.0 | 2.3 | 1.1 | 🟡 Норм |
| `zieng2_wl` | 1 / 0 | 2.4 | 0.0 | 2.3 | 1.1 | 🟡 Норм |
| `igareck_white_cidr_all` | 0 / 0 | 0.6 | 0.1 | 0.6 | 0.4 | 🟡 Норм |
| `igareck_white_mobile` | 0 / 0 | 0.5 | 0.1 | 0.5 | 0.4 | 🟡 Норм |
| `aviamasters_ru` | 0 / 0 | 0.3 | 0.1 | 0.3 | 0.2 | 🟡 Норм |
| `etoneya_wl` | 0 / 0 | 0.3 | 0.0 | 0.3 | 0.2 | 🟡 Норм |
| `gpucloud_wlr` | 0 / 0 | 0.3 | 0.0 | 0.3 | 0.2 | 🟡 Норм |
| `free18_v2ray` | 0 / 0 | 0.0 | 0.0 | 0.0 | 0.0 | 🔴 0 за 7д |
