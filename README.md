# FreeGate — Бесплатные VPN-подписки для РФ (Happ / VLESS / Hysteria2)

Автообновляемые бесплатные VPN-подписки (только **VLESS Reality**, **XHTTP-Reality**, **gRPC-Reality** и **Hysteria2**) с **двухэтапной проверкой**: сначала реальный отсев из России через **Xray-core** (+ 128 КБ тест и 2-е соединение от ТСПУ), затем проверка **YouTube, Gemini, ChatGPT, Instagram, Discord, Twitch** и определение реальной страны выхода.  
Подписки обновляются **автоматически каждые 2–4 часа** (мгновенно после прогона SourceCraft + резервный cron на GitHub) — достаточно добавить ссылку или отсканировать QR-код **один раз**.

> **Удобный сайт (кнопка «Добавить в Happ в 1 клик», живые счётчики и зеркала):**  
> 🌐 **https://notsawadawa177.github.io/vpn-keys-checker/**
>
> VPN из доступных источников! | [@minelacs](https://t.me/minelacs) — Он такой один!

## Готовые подписки для Happ (ссылки + QR-коды)

> В приложении **Happ** нажмите `+` → **Сканировать QR-код** (или **Вставить из буфера**).  
> При обновлении подписки внутри Happ (вручную или автоматически раз в час) всегда подтягиваются свежие проверенные серверы.  
> Для **голосового Discord и онлайн-игр на ПК** обязательно включайте в Happ **TUN-режим** (системный прокси не передаёт UDP).

<table>
  <thead>
    <tr>
      <th>Подписка и ссылка</th>
      <th align="center">QR-код (нажмите, чтобы открыть крупнее)</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>
        <b>Всё сразу</b><br />
        <code>Универсал</code> + сбалансированный микс без дублей<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/all.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/all.png"><img src="assets/qr/all.png" alt="QR all" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Автовыбор (1 кнопка • Happ JSON)</b><br />
        Единое подключение без списка серверов: сам выбирает лучший <code>Универсал</code> по пингу (<code>leastPing</code>) + РФ-сайты (<code>.ru</code>, банки, Госуслуги) идут напрямую<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/auto.json</code>
      </td>
      <td align="center">
        <a href="assets/qr/auto.png"><img src="assets/qr/auto.png" alt="QR auto" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Универсал</b><br />
        Серверы, где работают все сервисы сразу (YouTube + AI + соцсети)<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/universal.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/universal.png"><img src="assets/qr/universal.png" alt="QR universal" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Для игр</b><br />
        Близкая Европа + проверенный UDP (0% потерь) + стабильный Discord (чат и войс), только TCP-Reality и Hysteria2<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/games.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/games.png"><img src="assets/qr/games.png" alt="QR games" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>YouTube</b><br />
        Проверены на отсутствие бот-заглушки и адекватную скорость<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/youtube.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/youtube.png"><img src="assets/qr/youtube.png" alt="QR youtube" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Нейросети (AI)</b><br />
        Проверены на Gemini + ChatGPT без геоблока и Google CAPTCHA<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/ai.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/ai.png"><img src="assets/qr/ai.png" alt="QR ai" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Соцсети</b><br />
        Instagram, Discord, Twitch<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/socials.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/socials.png"><img src="assets/qr/socials.png" alt="QR socials" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Белые списки (проверенные)</b><br />
        Ключи для обхода мобильных ограничений (проверенные Xray)<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/whitelist.png"><img src="assets/qr/whitelist.png" alt="QR whitelist" width="200" /></a>
      </td>
    </tr>
    <tr>
      <td>
        <b>Белые списки (резерв РФ-вход)</b><br />
        Дополнительные WL-релеи на случай, если сервер пускает только с РФ IP<br /><br />
        <code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/whitelist_unverified.txt</code>
      </td>
      <td align="center">
        <a href="assets/qr/whitelist_unverified.png"><img src="assets/qr/whitelist_unverified.png" alt="QR whitelist unverified" width="200" /></a>
      </td>
    </tr>
  </tbody>
</table>

**Живой отчёт последней проверки:** [report.md (`subs`)](https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/report.md)

<details>
<summary><b>Запасные CDN-зеркала (jsDelivr — если без VPN не обновляется GitHub Raw)</b></summary>

<br />

Если на мобильной сети или при белых списках `raw.githubusercontent.com` не грузится, используйте зеркала через **jsDelivr** (кэш автоматически сбрасывается после каждого обновления):

* **Всё сразу:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/all.txt`
* **Автовыбор (1 кнопка, Happ JSON):** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/auto.json`
* **Универсал:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/universal.txt`
* **Для игр:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/games.txt`
* **YouTube:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/youtube.txt`
* **Нейросети (AI):** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/ai.txt`
* **Соцсети:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/socials.txt`
* **Белые списки:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/whitelist.txt`
* **Белые списки (резерв):** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/whitelist_unverified.txt`
* **Страны:** `https://cdn.jsdelivr.net/gh/notsawadawa177/vpn-keys-checker@subs/countries/<код>.txt` (например, `de.txt`, `nl.txt`, `pl.txt`)

</details>

<details>
<summary><b>Подписки по странам (16 регионов — ссылки и QR-коды)</b></summary>

<br />

<table>
  <thead>
    <tr>
      <th>Страна и ссылка</th>
      <th align="center">QR-код</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>🇳🇱 <b>Нидерланды</b> (<code>NL</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/nl.txt</code></td>
      <td align="center"><a href="assets/qr/countries/nl.png"><img src="assets/qr/countries/nl.png" alt="QR NL" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇩🇪 <b>Германия</b> (<code>DE</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/de.txt</code></td>
      <td align="center"><a href="assets/qr/countries/de.png"><img src="assets/qr/countries/de.png" alt="QR DE" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇺🇸 <b>США</b> (<code>US</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/us.txt</code></td>
      <td align="center"><a href="assets/qr/countries/us.png"><img src="assets/qr/countries/us.png" alt="QR US" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇵🇱 <b>Польша</b> (<code>PL</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/pl.txt</code></td>
      <td align="center"><a href="assets/qr/countries/pl.png"><img src="assets/qr/countries/pl.png" alt="QR PL" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇫🇷 <b>Франция</b> (<code>FR</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/fr.txt</code></td>
      <td align="center"><a href="assets/qr/countries/fr.png"><img src="assets/qr/countries/fr.png" alt="QR FR" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇫🇮 <b>Финляндия</b> (<code>FI</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/fi.txt</code></td>
      <td align="center"><a href="assets/qr/countries/fi.png"><img src="assets/qr/countries/fi.png" alt="QR FI" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇪🇪 <b>Эстония</b> (<code>EE</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/ee.txt</code></td>
      <td align="center"><a href="assets/qr/countries/ee.png"><img src="assets/qr/countries/ee.png" alt="QR EE" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇱🇹 <b>Литва</b> (<code>LT</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/lt.txt</code></td>
      <td align="center"><a href="assets/qr/countries/lt.png"><img src="assets/qr/countries/lt.png" alt="QR LT" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇱🇻 <b>Латвия</b> (<code>LV</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/lv.txt</code></td>
      <td align="center"><a href="assets/qr/countries/lv.png"><img src="assets/qr/countries/lv.png" alt="QR LV" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇸🇪 <b>Швеция</b> (<code>SE</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/se.txt</code></td>
      <td align="center"><a href="assets/qr/countries/se.png"><img src="assets/qr/countries/se.png" alt="QR SE" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇨🇭 <b>Швейцария</b> (<code>CH</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/ch.txt</code></td>
      <td align="center"><a href="assets/qr/countries/ch.png"><img src="assets/qr/countries/ch.png" alt="QR CH" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇬🇧 <b>Великобритания</b> (<code>GB</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/gb.txt</code></td>
      <td align="center"><a href="assets/qr/countries/gb.png"><img src="assets/qr/countries/gb.png" alt="QR GB" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇹🇷 <b>Турция</b> (<code>TR</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/tr.txt</code></td>
      <td align="center"><a href="assets/qr/countries/tr.png"><img src="assets/qr/countries/tr.png" alt="QR TR" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇧🇬 <b>Болгария</b> (<code>BG</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/bg.txt</code></td>
      <td align="center"><a href="assets/qr/countries/bg.png"><img src="assets/qr/countries/bg.png" alt="QR BG" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇸🇬 <b>Сингапур</b> (<code>SG</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/sg.txt</code></td>
      <td align="center"><a href="assets/qr/countries/sg.png"><img src="assets/qr/countries/sg.png" alt="QR SG" width="180" /></a></td>
    </tr>
    <tr>
      <td>🇯🇵 <b>Япония</b> (<code>JP</code>)<br /><br /><code>https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/countries/jp.txt</code></td>
      <td align="center"><a href="assets/qr/countries/jp.png"><img src="assets/qr/countries/jp.png" alt="QR JP" width="180" /></a></td>
    </tr>
  </tbody>
</table>

</details>

---

## Как работает

1. **Собирает ключи** из публичных GitHub-подписок и внешних источников ([config/sources.yaml](config/sources.yaml)), разделяя обычные источники и источники **Белых списков**.
2. **Фильтрует протоколы** против ТСПУ/DPI: оставляет строго **`VLESS (TCP-Reality / XHTTP-Reality / gRPC-Reality)`** и **`Hysteria2`**. Отбрасывает `security=none`, IP в SNI (для Reality), приватные IP и дубликаты.
3. **Проверяет по-настоящему через `xray-core`** (батчами в одном процессе):
   - Stage 1 (РФ / SourceCraft): быстрый TCP-префильтр (UDP/Hy2 пропускаются напрямую), скачивание **≥ 128 КБ** и повторное соединение против 16 КБ-блокировок ТСПУ.
   - Stage 2 (GitHub Actions): реальный HTTPS-трафик (**≥ 64 КБ**), определение **реальной страны выхода (Exit IP)**.
   - Проверка сервисов: **YouTube** (детект бот-заглушки + скорость чанка ≥ 80 КБ/с), **Gemini** (Google GeoIP API + `/app` с `SOCS`), **ChatGPT**, **Instagram**, **Discord** (реальный WebSocket шлюз `gateway.discord.gg` + API/CDN + UDP STUN для войса), **Twitch**, а также **UDP без потерь** для категории **«Для игр»**.
4. **Публикует подписки под Happ** автоматически в отдельную однокоммитную ветку `subs` (включая однокнопочный `auto.json` с `leastPing` + `RU-DIRECT`), не засоряя историю `main`.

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

# Двухэтапные режимы:
python run.py --stage ru
python run.py --stage github

# Полный прогон по настройкам из config/settings.yaml:
python run.py
```

Скрипт сам скачает актуальный бинарник `xray-core` в `bin/`, прогонит проверки и сохранит результат в `output/` (включая таблицу по странам `output/report.md`).
