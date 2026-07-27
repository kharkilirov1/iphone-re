# NECPRace — сборка и sideload через AltStore + GitHub Actions

Цепочка запуска PoC без своего Mac и без Apple Developer аккаунта. Всё, что нужно
для сборки, делает GitHub Actions; всё, что нужно для запуска, делает AltStore.

```
push в репозиторий
     │
     ▼
GitHub Actions (macos-latest + Xcode)
     │  poc/build_ipa.sh  →  poc/dist/NECPRace.ipa (UNSIGNED)
     ▼
скачиваешь NECPRace.ipa (artifact)
     │
     ▼
AltServer (Windows PC, уже стоит — ../AltServer/, ../AltInstaller.zip)
     │  подписывает ipa твоим Apple ID (free = 7 дней, paid $99/год = до года)
     ▼
iPhone 17 Pro Max, iOS 26.5.2  →  тап по иконке → гонка идёт
```

## 0. Что лежит в каталоге

| Файл | Назначение |
|---|---|
| `poc/necp_race_trigger.c` | C-ядро: 2 потока, read `0x1b` ↔ write `0x12` |
| `poc/necp_race_trigger.h` | публичный API для ObjC-обёртки |
| `poc/app/main.m` | UIKit-обёртка: экран с счётчиками |
| `poc/app/Info.plist` | bundle id `com.research.necp.race` |
| `poc/app/NECPRace.entitlements` | публичные права + комментарий про приватные |
| `poc/build_ipa.sh` | сборка unsigned ipa через `xcrun` (без .xcodeproj) |
| `.github/workflows/build.yml` | CI на `macos-latest`, artifact `NECPRace-ipa` |
| `AltServer/` (родительский каталог) | уже стоящий AltInstaller.msi + setup.exe |
| `AltInstaller.zip` | то же, архивом |

## 1. Сборка IPA (GitHub Actions, без Mac)

1. Залей этот каталог в новый **приватный** GitHub-репозиторий. Внутри репозитория
   структура:
   ```
   .github/workflows/build.yml
   poc/...
   BUG_BOUNTY_REPORT_DRAFT.md
   decomp/...            (опционально, можно не заливать — тяжёлый)
   ```
2. Actions → "Build NECPRace IPA" → Run workflow (или просто пуши в `poc/`).
3. Через 2–4 минуты в сводке run'а появится artifact **`NECPRace-ipa`**.
   Скачай и разархивируй → `NECPRace.ipa`.

 runner не подписывает IPA специально — подпись ставит AltStore на твоей машине
 твоим Apple ID. Поэтому CI не требует никаких Apple-секретов.

## 2. Sideload через AltStore (на Windows, инсталлер уже есть)

`../AltServer/setup.exe` (или `../AltInstaller.zip`) — это штатный AltServer для
Windows. Если ещё не установлен:

1. Установи iCloud и AltServer (оба — в `..` рядом с этим PoC: `iCloudSetup.exe`,
   `AltServer/setup.exe`). Запусти AltServer, войди в Apple ID.
2. Подключи iPhone по USB, доверяй компьютеру.
3. AltStore иконка в трее → **Sideload .ipa** → выбери `NECPRace.ipa`.
4. На iPhone: Настройки → Основные → VPN и управление устройством →
   доверяй своему Apple ID как разработчику.
5. Открывай **NECPRace**. Экран сразу покажет счётчики гонки.

7-дневный лимит (free-аккаунт) — AltServer авто-продлевает по Wi-Fi, когда PC включён.
Paid $99/год убирает лимит до 1 года и лимит в 3 приложения.

## 3. Чтение результатов

Экран приложения обновляется раз в секунду:

```
attempts=N ok=N einval=N other=N flagged=N
```

| Поле | Что значит |
|---|---|
| `attempts` | сколько раз read-side вызвал `necp_client_action` (sel 0x1b) |
| `ok` | сколько раз `0x1b` вернулся успешно — **каждое подозрительно**, фиксируй |
| `einval` | race miss / нет регистрации — ожидаемо и доброкачественно |
| `other` | прочие ошибки, включая **EPERM/EAUTH** (см. "Known gate" ниже) |
| `flagged` | сколько раз первый qword stats-буфера выглядел как kernel pointer — **это leak signal** |

При завершении гонки (или при закрытии gate) экран покажет блок:

```
=== GATE CLOSED — useful diagnostic for the report ===
  stage : necp_open            ← на каком syscall закрылось
  errno : 1  (EPERM — ...)     ← что это значит
```

Возможные исходы на чистом устройстве (все — полезные данные для репорта):

| errno | stage | Значение |
|---|---|---|
| 1 (EPERM) | necp_open / get_flow_statistics | MACF-gate закрыл доступ — нет приватного necp entitlement'а |
| 80 (EAUTH) | add_flow / get_flow_statistics | HMAC client_id не сошёлся — подпись требует Apple-entitlement |
| 22 (EINVAL) | add_flow / get_flow_statistics | args невалидны / нет регистрации — гонка не стартует |
| — | (running) | гонка идёт; смотри `ok`/`flagged` |

Если на экране появится `[!] possible kernel pointer in stats: 0xffff...` — это
**подтверждённый info-leak**. Сохрани скриншот, не распространяй, приложи к репорту.

## 4. ABI (исправлено в этой сессии)

Раньше здесь был устаревший текст про `/dev/necp` + ioctl — **неверно**. Реальный
ABI (по XNU 12377.1.9 `syscalls.master`, проверено этой сессией):

```c
SYS_necp_open          = 501   int necp_open(int flags);
SYS_necp_client_action = 502   int necp_client_action(int fd, uint32_t action,
                              uuid_t client_id, size_t client_id_len,
                              uint8_t *buffer, size_t buffer_size);
```

Action-константы (XNU `bsd/net/necp.h`):
- `NECP_CLIENT_ACTION_ADD_FLOW`            = 17 (0x11)
- `NECP_CLIENT_ACTION_REMOVE_FLOW`         = 18 (0x12)
- `NECP_CLIENT_ACTION_GET_FLOW_STATISTICS` = 27 (0x1b)

PoC вызывает их как raw syscalls через `syscall(501, ...)` / `syscall(502, ...)`,
без `<net/necp.h>` (он приватный в iOS SDK).

## 5. Known gate: приватный necp entitlement (главный риск)

Диспетчер `necp_client_action` **перед** switch вызывает MACF-gate. На обычном
sideloaded приложении без приватного network-entitlement'а syscall вернётся с
**EPERM** (gate) или **EAUTH** (HMAC client_id) ещё до достижения гонки. PoC это
детектит: `g_gate_errno` + `g_gate_stage` фиксируют errno и этап.

**AltStore НЕ выдаёт приватные entitlement'ы Apple** — только dev-cert. Способы
обойти gate:

| Способ | Что нужно | Реалистичность |
|---|---|---|
| Jailbreak (dopamine-style, когда выйдет для 27) + AMFI-patch | JB для iOS 27 beta + права `ldid -S` | ждать публичного релиза |
| Apple Internal / dev-fused build | доступ к Internal | обычно нет |
| Проверить, что gate пропустит на твоём конкретном билде | только запустить |  Именно это ты и сделаешь |

**План A**: sideload через AltStore → запустить на iPhone 27 beta → посмотреть errno.
Даже EPERM — это валидный сигнал для репорта (доказывает, что gate работает, а баг
живёт за ним). Если `ok > 0` или `flagged > 0` — есть результат для upper-tier bounty.

## 6. Что НЕ делает этот PoC (честно)

1. **Нет heap-groom** — на PAC-билде даже при успешной гонке re-check падает на
   NULL (destroy зануляет `+0x88` до free; подтверждено в 27 beta по
   `STR XZR,[Xn,#0x88]` @ `0xfffffff00ae8909c`). Для real leak нужен reclaim слота
   объектом с правильным подписанным указателем — exploit-dev уровня недель.
2. **Только read-side leak**, write-примитив / ROP-цепочка не реализованы (отдельная
   задача; см. заметки в BUG_BOUNTY_REPORT_DRAFT.md).
3. **add_flow передаёт минимальный буфер** — если ядро требует криптографически
   подписанный client_id (HMAC «NECP Application ID»), add_flow вернёт EAUTH и
   гонка не стартует. Это и есть один из ожидаемых gate-исходов.

## 7. Соответствие найденному в бинарнике

Все константы в коде сверены с ground truth **этой сессии**:

| Константа в PoC | Источник |
|---|---|
| `SYS_necp_open = 501` | XNU 12377.1.9 `syscalls.master` |
| `SYS_necp_client_action = 502` | XNU 12377.1.9 `syscalls.master` |
| `ACT_ADD_FLOW = 17 (0x11)` | XNU `bsd/net/necp.h` |
| `ACT_REMOVE_FLOW = 18 (0x12)` | XNU necp.h + `decomp/necp_client_action.c:80-81` |
| `ACT_GET_FLOW_STATISTICS = 27 (0x1b)` | XNU necp.h + `decomp/necp_client_action.c:104-105` |
| `FLOW_STATS_SIZE = 0x1ac` | copyout в `decomp/necp_client_get_flow_statistics.c:185` |
| necp-функции в 27 beta | `ios27_beta/necp_funcs_27beta.json` (адреса `0xfffffff00ae...`) |
| `+0x88` null-before-free в 27 beta | `STR XZR,[Xn,#0x88]` @ `0xfffffff00ae8909c` |

