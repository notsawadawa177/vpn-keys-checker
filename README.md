# VPN Keys Checker (Happ / Xray-core)

Автоматический сборщик, реальный чекер через **Xray-core** и генератор подписок под **Happ** (и любые Xray/v2ray клиенты).

## Как работает

1. **Собирает ключи** из публичных GitHub-подписок и Telegram-каналов (`t.me/s/<channel>`), разделяя обычные источники и источники **Белых списков** ([config/sources.yaml](config/sources.yaml)).
2. **Фильтрует протоколы** против ТСПУ/DPI: оставляет `VLESS (Reality / XHTTP / TLS)`, `Hysteria2`, `Trojan (TLS/Reality)`, `VMess (TLS)`. Отбрасывает `security=none`, приватные IP и дубликаты.
3. **Проверяет по-настоящему через `xray-core`** (батчами в одном процессе):
   - Быстрый TCP-префильтр (пропускает UDP/Hysteria2 без потерь).
   - Реальный HTTPS-трафик через туннель, замер задержки и определение **реальной страны выхода (Exit IP)**.
   - Проверка сервисов: **YouTube** (включая детект бот-заглушки + замер скорости чанка), **Gemini**, **ChatGPT**, **Instagram**, **Discord**, **Twitch**.
4. **Публикует подписки под Happ** каждый час в отдельную однокоммитную ветку `subs` (чтобы история `main` оставалась чистой).

## Готовые ссылки подписок для Happ

Добавьте нужную ссылку в Happ как подписку:

| Категория | Ссылка на подписку (`subs`) |
|---|---|
| Всё сразу (`Универсал` + микс без дублей) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/all.txt` |
| Универсал (YouTube + AI + соцсети) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/universal.txt` |
| YouTube (без бот-чека) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/youtube.txt` |
| Нейросети (Gemini + ChatGPT) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/ai.txt` |
| Соцсети (Instagram / Discord / Twitch) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/socials.txt` |
| Белые списки (проверенные) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist.txt` |
| Белые списки (резерв РФ-вход) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist_unverified.txt` |
| По странам (примеры: `nl`, `de`, `us`, `pl`, `fi`, `fr`) | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/de.txt` |
| Живой отчёт последней проверки | `https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/report.md` |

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
