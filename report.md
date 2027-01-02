# Отчёт проверки VPN-конфигов

**Обновлено:** `2027-01-02 21:07:18 UTC`
**Двухэтапный РФ-фильтр (`ru-pool`):** Активен (возраст 0.8ч, 287 нод, 128КБ анти-ТСПУ)

## Сводка
- Уникальных валидных собрано: **287**
- Проверено через Xray-core: **286**
- Живых серверов: **269**

## Категории подписок (`output/`)
| Файл | Описание | Кол-во |
|---|---|---|
| `output/all.txt` | Всё сразу (микс без дублей) | 75 |
| `output/auto.json` | Автовыбор 1 кнопкой (Happ JSON • Универсал + RU-Direct) | 15 |
| `output/universal.txt` | Универсал (все сервисы сразу) | 19 |
| `output/games.txt` | Для игр (UDP 0% потерь + Европа + Discord) | 42 |
| `output/youtube.txt` | YouTube (без бот-чека) | 67 |
| `output/ai.txt` | Нейросети (Gemini + ChatGPT) | 26 |
| `output/socials.txt` | Соцсети (IG / DC / Twitch) | 78 |
| `output/whitelist.txt` | Белые списки (проверенные) | 82 |
| `output/whitelist_unverified.txt` | Белые списки (резерв РФ-вход) | 5 |

## Состав `all.txt` по блокам
`[Универсал]`: 13, `[Игры]`: 12, `[YT]`: 12, `[AI]`: 6, `[Social]`: 10, `[WL]`: 15, `[DE]`: 0, `[NL]`: 1, `[PL]`: 0, `[FI]`: 0, `[FR]`: 2, `[US]`: 4

## Доступность сервисов среди живых нод
| Сервис | Прошли проверку |
|---|---|
| youtube | 201 |
| gemini | 72 |
| chatgpt | 199 |
| instagram | 209 |
| discord | 243 |
| twitch | 259 |
| discord_ws | 248 |
| udp_ok | 255 |
| udp_lossless | 245 |

## Распределение по странам (реальный Exit IP)
| Страна | Код | Живых | Файл подписки |
|---|---|---|---|
| 🇺🇸 США | `US` | 80 | `output/countries/us.txt` |
| 🇭🇰 HK | `HK` | 48 | — |
| 🇳🇱 Нидерланды | `NL` | 30 | `output/countries/nl.txt` |
| 🇩🇪 Германия | `DE` | 21 | `output/countries/de.txt` |
| 🇫🇷 Франция | `FR` | 18 | `output/countries/fr.txt` |
| 🇵🇱 Польша | `PL` | 9 | `output/countries/pl.txt` |
| 🇪🇸 Испания | `ES` | 8 | — |
| 🇬🇧 Великобритания | `GB` | 6 | `output/countries/gb.txt` |
| 🇨🇦 Канада | `CA` | 5 | — |
| 🇱🇻 Латвия | `LV` | 4 | `output/countries/lv.txt` |
| 🇸🇪 Швеция | `SE` | 4 | `output/countries/se.txt` |
| 🇹🇷 Турция | `TR` | 4 | `output/countries/tr.txt` |
| 🇨🇭 Швейцария | `CH` | 4 | `output/countries/ch.txt` |
| 🇫🇮 Финляндия | `FI` | 3 | `output/countries/fi.txt` |
| 🇮🇹 Италия | `IT` | 3 | — |
| 🇧🇷 BR | `BR` | 3 | — |
| 🇧🇬 Болгария | `BG` | 2 | `output/countries/bg.txt` |
| 🇸🇬 Сингапур | `SG` | 2 | `output/countries/sg.txt` |
| 🇷🇺 Россия | `RU` | 2 | — |
| 🇮🇩 ID | `ID` | 2 | — |
| 🇱🇹 Литва | `LT` | 1 | `output/countries/lt.txt` |
| 🇹🇼 TW | `TW` | 1 | — |
| 🇯🇵 Япония | `JP` | 1 | `output/countries/jp.txt` |
| 🇧🇭 BH | `BH` | 1 | — |
| 🇩🇰 DK | `DK` | 1 | — |
| 🇰🇿 Казахстан | `KZ` | 1 | — |
| 🇨🇴 CO | `CO` | 1 | — |
| 🇨🇱 CL | `CL` | 1 | — |
| 🇬🇷 GR | `GR` | 1 | — |
| 🇮🇱 IL | `IL` | 1 | — |
| 🇰🇷 Южная Корея | `KR` | 1 | — |

## Транспорты среди живых
| Транспорт | Кол-во |
|---|---|
| Reality | 199 |
| Hy2 | 60 |
| XHTTP-Reality | 10 |

## Рейтинг источников (сейчас и среднее за 7 дней — 65 прогонов)
| Источник | Сейчас (жив / all.txt) | Ср. живых (7д) | Ср. Универсал (7д) | Ср. WL (7д) | Ср. в all.txt (7д) | Статус |
|---|---|---|---|---|---|---|
| `rjsxrd_bypass_all` | 200 / 57 | 211.8 | 13.7 | 205.0 | 52.3 | 🟢 Топ |
| `nikita29a_mirror1` | 103 / 52 | 110.8 | 15.3 | 70.1 | 47.6 | 🟢 Топ |
| `argh94_proxies` | 21 / 14 | 21.5 | 4.0 | 14.7 | 13.2 | 🟢 Топ |
| `daily_free_vpn` | 31 / 16 | 20.7 | 6.7 | 15.2 | 11.9 | 🟢 Топ |
| `subzio_hysteria2` | 54 / 9 | 17.7 | 2.5 | 11.2 | 6.8 | 🟢 Топ |
| `shatakvpn_vless` | 19 / 11 | 10.1 | 2.1 | 7.3 | 5.1 | 🟢 Топ |
| `wlunlocker_vpn2` | 14 / 5 | 10.2 | 2.3 | 7.4 | 4.8 | 🟢 Топ |
| `wuqb2i4f_toolkit` | 2 / 2 | 4.7 | 1.4 | 3.1 | 3.8 | 🟢 Топ |
| `aviamasters_verified` | 0 / 0 | 6.3 | 0.6 | 3.6 | 3.6 | 🟢 Топ |
| `subzio_xhttp` | 8 / 3 | 13.2 | 0.5 | 8.1 | 2.7 | 🟡 Норм |
| `acymz_autovpn` | 4 / 4 | 3.4 | 0.6 | 3.0 | 2.5 | 🟡 Норм |
| `igareck_vless_rus` | 1 / 1 | 4.8 | 0.3 | 2.6 | 1.8 | 🟡 Норм |
| `zieng2_lite` | 2 / 2 | 1.7 | 0.0 | 1.7 | 1.1 | 🟡 Норм |
| `zieng2_wl` | 2 / 2 | 1.7 | 0.0 | 1.7 | 1.1 | 🟡 Норм |
| `aviamasters_ru` | 1 / 1 | 2.5 | 0.1 | 2.4 | 0.9 | 🟡 Норм |
| `igareck_white_cidr_all` | 1 / 1 | 1.6 | 0.0 | 1.5 | 0.5 | 🟡 Норм |
| `igareck_white_mobile` | 1 / 1 | 1.5 | 0.0 | 1.4 | 0.5 | 🟡 Норм |
| `igareck_vless_mobile` | 1 / 1 | 1.1 | 0.1 | 0.7 | 0.4 | 🟡 Норм |
| `etoneya_wl` | 0 / 0 | 0.4 | 0.0 | 0.4 | 0.1 | 🟡 Норм |
| `free18_v2ray` | 0 / 0 | 0.0 | 0.0 | 0.0 | 0.0 | 🔴 0 за 7д |
| `gpucloud_wlr` | 0 / 0 | 0.0 | 0.0 | 0.0 | 0.0 | 🟡 Норм |
