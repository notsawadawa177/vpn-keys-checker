# Отчёт проверки VPN-конфигов

**Обновлено:** `2026-12-12 05:52:02 UTC`

## Сводка
- Уникальных валидных собрано: **13687**
- Проверено через Xray-core: **1207**
- Живых серверов: **213**

## Категории подписок (`output/`)
| Файл | Описание | Кол-во |
|---|---|---|
| `output/all.txt` | Всё сразу (микс без дублей) | 84 |
| `output/universal.txt` | Универсал (все сервисы сразу) | 64 |
| `output/youtube.txt` | YouTube (без бот-чека) | 108 |
| `output/ai.txt` | Нейросети (Gemini + ChatGPT) | 79 |
| `output/socials.txt` | Соцсети (IG / DC / Twitch) | 113 |
| `output/whitelist.txt` | Белые списки (проверенные) | 59 |
| `output/whitelist_unverified.txt` | Белые списки (резерв РФ-вход) | 150 |

## Состав `all.txt` по блокам
`[Универсал]`: 15, `[YT]`: 12, `[AI]`: 12, `[Social]`: 10, `[WL]`: 15, `[DE]`: 2, `[NL]`: 6, `[PL]`: 1, `[FI]`: 0, `[FR]`: 5, `[US]`: 6

## Доступность сервисов среди живых нод
| Сервис | Прошли проверку |
|---|---|
| youtube | 165 |
| gemini | 122 |
| chatgpt | 157 |
| instagram | 146 |
| discord | 165 |
| twitch | 163 |

## Распределение по странам (реальный Exit IP)
| Страна | Код | Живых | Файл подписки |
|---|---|---|---|
| 🇺🇸 США | `US` | 43 | `output/countries/us.txt` |
| 🇳🇱 Нидерланды | `NL` | 39 | `output/countries/nl.txt` |
| 🇩🇪 Германия | `DE` | 29 | `output/countries/de.txt` |
| 🌐 XX | `XX` | 20 | — |
| 🇫🇷 Франция | `FR` | 9 | `output/countries/fr.txt` |
| 🇫🇮 Финляндия | `FI` | 8 | `output/countries/fi.txt` |
| 🇬🇧 Великобритания | `GB` | 8 | `output/countries/gb.txt` |
| 🇪🇪 Эстония | `EE` | 7 | `output/countries/ee.txt` |
| 🇸🇬 Сингапур | `SG` | 7 | `output/countries/sg.txt` |
| 🇵🇱 Польша | `PL` | 6 | `output/countries/pl.txt` |
| 🇯🇵 Япония | `JP` | 5 | `output/countries/jp.txt` |
| 🇸🇪 Швеция | `SE` | 4 | `output/countries/se.txt` |
| 🇭🇰 HK | `HK` | 4 | — |
| 🇨🇭 Швейцария | `CH` | 3 | `output/countries/ch.txt` |
| 🇧🇬 Болгария | `BG` | 3 | `output/countries/bg.txt` |
| 🇷🇺 Россия | `RU` | 3 | — |
| 🇨🇦 Канада | `CA` | 3 | — |
| 🇱🇻 Латвия | `LV` | 2 | `output/countries/lv.txt` |
| 🇱🇹 Литва | `LT` | 2 | `output/countries/lt.txt` |
| 🇪🇸 Испания | `ES` | 2 | — |
| 🇰🇷 KR | `KR` | 2 | — |
| 🇰🇿 Казахстан | `KZ` | 2 | — |
| 🇧🇾 BY | `BY` | 1 | — |
| 🇮🇳 IN | `IN` | 1 | — |

## Транспорты среди живых
| Транспорт | Кол-во |
|---|---|
| Reality | 138 |
| VMess | 33 |
| XHTTP-Reality | 17 |
| Hy2 | 14 |
| Trojan | 11 |
