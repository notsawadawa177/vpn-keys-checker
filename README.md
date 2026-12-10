# VPN Keys Checker (Happ / Xray-core)

Автоматический сборщик, реальный чекер через **Xray-core** и генератор подписок под **Happ** (и любые Xray/v2ray клиенты).  
Подписки обновляются **автоматически каждый час** — достаточно добавить ссылку или отсканировать QR-код **один раз**.

## Готовые подписки для Happ (ссылки + QR-коды)

> В приложении **Happ** нажмите `+` → **Сканировать QR-код** (или **Вставить из буфера**).  
> При обновлении подписки внутри Happ (вручную или автоматически раз в час) всегда подтягиваются свежие проверенные серверы.

| Категория | Ссылка для копирования | QR-код |
|---|---|---|
| **Всё сразу** (`Универсал` + микс без дублей) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/all.txt` | <img src="assets/qr/all.png" alt="QR all" width="135" /> |
| **Универсал** (YouTube + AI + соцсети) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/universal.txt` | <img src="assets/qr/universal.png" alt="QR universal" width="135" /> |
| **YouTube** (без бот-заглушки + скорость) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/youtube.txt` | <img src="assets/qr/youtube.png" alt="QR youtube" width="135" /> |
| **Нейросети (AI)** (Gemini + ChatGPT) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/ai.txt` | <img src="assets/qr/ai.png" alt="QR ai" width="135" /> |
| **Соцсети** (Instagram / Discord / Twitch) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/socials.txt` | <img src="assets/qr/socials.png" alt="QR socials" width="135" /> |
| **Белые списки** (проверенные) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist.txt` | <img src="assets/qr/whitelist.png" alt="QR whitelist" width="135" /> |
| **Белые списки (резерв)** (РФ-вход) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist_unverified.txt` | <img src="assets/qr/whitelist_unverified.png" alt="QR whitelist unverified" width="135" /> |

**Живой отчёт последней проверки:** [report.md (`subs`)](https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/report.md)

<details>
<summary><b>Подписки по странам (16 регионов — ссылки и QR-коды)</b></summary>

<br />

| Страна | Ссылка для копирования | QR-код |
|---|---|---|
| 🇳🇱 **Нидерланды** (`NL`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/nl.txt` | <img src="assets/qr/countries/nl.png" alt="QR NL" width="120" /> |
| 🇩🇪 **Германия** (`DE`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/de.txt` | <img src="assets/qr/countries/de.png" alt="QR DE" width="120" /> |
| 🇺🇸 **США** (`US`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/us.txt` | <img src="assets/qr/countries/us.png" alt="QR US" width="120" /> |
| 🇵🇱 **Польша** (`PL`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/pl.txt` | <img src="assets/qr/countries/pl.png" alt="QR PL" width="120" /> |
| 🇫🇷 **Франция** (`FR`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/fr.txt` | <img src="assets/qr/countries/fr.png" alt="QR FR" width="120" /> |
| 🇫🇮 **Финляндия** (`FI`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/fi.txt` | <img src="assets/qr/countries/fi.png" alt="QR FI" width="120" /> |
| 🇪🇪 **Эстония** (`EE`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/ee.txt` | <img src="assets/qr/countries/ee.png" alt="QR EE" width="120" /> |
| 🇱🇹 **Литва** (`LT`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/lt.txt` | <img src="assets/qr/countries/lt.png" alt="QR LT" width="120" /> |
| 🇱🇻 **Латвия** (`LV`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/lv.txt` | <img src="assets/qr/countries/lv.png" alt="QR LV" width="120" /> |
| 🇸🇪 **Швеция** (`SE`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/se.txt` | <img src="assets/qr/countries/se.png" alt="QR SE" width="120" /> |
| 🇨🇭 **Швейцария** (`CH`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/ch.txt` | <img src="assets/qr/countries/ch.png" alt="QR CH" width="120" /> |
| 🇬🇧 **Великобритания** (`GB`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/gb.txt` | <img src="assets/qr/countries/gb.png" alt="QR GB" width="120" /> |
| 🇹🇷 **Турция** (`TR`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/tr.txt` | <img src="assets/qr/countries/tr.png" alt="QR TR" width="120" /> |
| 🇧🇬 **Болгария** (`BG`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/bg.txt` | <img src="assets/qr/countries/bg.png" alt="QR BG" width="120" /> |
| 🇸🇬 **Сингапур** (`SG`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/sg.txt` | <img src="assets/qr/countries/sg.png" alt="QR SG" width="120" /> |
| 🇯🇵 **Япония** (`JP`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/jp.txt` | <img src="assets/qr/countries/jp.png" alt="QR JP" width="120" /> |

</details>

---

## Как работает

1. **Собирает ключи** из публичных GitHub-подписок и Telegram-каналов (`t.me/s/<channel>`), разделяя обычные источники и источники **Белых списков** ([config/sources.yaml](config/sources.yaml)).
2. **Фильтрует протоколы** против ТСПУ/DPI: оставляет `VLESS (Reality / XHTTP / TLS)`, `Hysteria2`, `Trojan (TLS/Reality)`, `VMess (TLS)`. Отбрасывает `security=none`, приватные IP и дубликаты.
3. **Проверяет по-настоящему через `xray-core`** (батчами в одном процессе):
   - Быстрый TCP-префильтр (пропускает UDP/Hysteria2 без потерь).
   - Реальный HTTPS-трафик через туннель, замер задержки и определение **реальной страны выхода (Exit IP)**.
   - Проверка сервисов: **YouTube** (включая детект бот-заглушки + замер скорости чанка), **Gemini**, **ChatGPT**, **Instagram**, **Discord**, **Twitch**.
4. **Публикует подписки под Happ** каждый час в отдельную однокоммитную ветку `subs` (чтобы история `main` оставалась чистой).

## Локальный запуск (тест)

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# Быстрый тестовый прогон (ограничив число кандидатов):
python run.py --max-general 350 --max-whitelist 150

# Полный прогон по настройкам из config/settings.yaml:
python run.py
```

Скрипт сам скачает актуальный бинарник `xray-core` в `bin/`, прогонит проверки и сохранит результат в `output/` (включая таблицу по странам `output/report.md`).
