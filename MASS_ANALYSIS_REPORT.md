# Масштабный статический анализ kernelcache iPhone (iOS 26.5.2)

**Дата:** 2026-07-25
**Объект:** iPhone18,2 (iPhone 17 Pro Max), iOS 26.5.2 (23F84), `kernelcache.release.v54`, arm64e
**Метод:** полностью автоматизированный конвейер на Windows: частичная загрузка IPSW →
IMG4/LZFSE-распаковка → глобальная база функций → восстановление имён → массовая
декомпиляция Ghidra → эвристический сканер + ручная верификация.

---

## 1. Инфраструктура (построена с нуля за сессию)

| Этап | Результат |
|---|---|
| Загрузка | IPSW 11.3 ГБ → извлечён только kernelcache (22 МБ) по HTTP Range (`fetch_kernelcache.py`) |
| Распаковка | IMG4/IM4P(krnl) → LZFSE → Mach-O 72.6 МБ, MH_FILESET, 298 kext |
| База функций | **186 719 function starts** (LC_FUNCTION_STARTS всех 298 entries), `kext_stats.json` |
| Имена | **33 823 функции именованы** через os_log-строки + ADRP/ADD-скан одним проходом (`func_names.json`) |
| Сплит | 8 приоритетных kext вырезаны в standalone Mach-O (`split/`) |
| Ghidra | Проект `iPhone2652` (полный kernelcache, 565K chained pointers) + проект `Kexts` (AVE2, полный автоанализ) |
| Массовая декомпиляция | **1046 приоритетных функций** декомпилировано, 0 ошибок (`decomp_bulk/`) |

## 2. Рейтинг attack surface (по размеру exec, обновлённый)

| Kext | Exec | Функций | Имен восстановлено |
|---|---|---|---|
| com.apple.kernel | 8850 KB | 21 133 | 3 123 |
| com.apple.driver.FairPlayIOKit | 2174 KB | 462 | — (мало os_log) |
| com.apple.iokit.IOThunderboltFamily | 1809 KB | 5 593 | 532 |
| com.apple.driver.AppleAVE2 | 1649 KB | 2 789 | 1 373 |
| com.apple.filesystems.apfs | 1313 KB | 2 337 | 1 082 |
| com.apple.driver.AppleH16ANEInterface | 1064 KB | 3 581 | 730 |
| com.apple.iokit.IOUSBHostFamily | 582 KB | 1 914 | — |
| com.apple.AGXG18P | 850 KB | 3 477 | — |

FairPlayIOKit: всего 462 функции на 2.1 МБ — гигантские функции (обфусцированный DRM-код),
аномалия, отдельный интерес. AppleM2ScalerCSCDriver: 8559 мелких функций (табличный код).

## 3. ГЛАВНЫЙ РЕЗУЛЬТАТ: FINDING 1 — это кластер из 5 уязвимых действий

Бинарная верификация показала, что паттерн «find_flow под FD-lock → retain(client) →
FD unlock → CLIENT lock → re-read `registration->client` → `copy_flow_stats(*(reg+0x90))` → copyout»
повторён в **пяти** обработчиках `necp_client_action`:

| # | Функция | Адрес | Action-код |
|---|---|---|---|
| 1 | necp_client_get_flow_statistics | 0xfffffe000a9a61b0 | 0x1b |
| 2 | necp_client_get_signed_client_id | 0xfffffe000a9a5c80 | 0x18 |
| 3 | necp_client_set_signed_client_id | 0xfffffe000a9a5ebc | 0x19 |
| 4 | necp_client_sign | 0xfffffe000a9a560c | 0x14 |
| 5 | necp_client_validate | 0xfffffe000a9a20... | 0x17 |

Все пять — через один necp fd, общий MACF-gate. Это усиливает кейс для Apple:
системный дефект lifetime-модели `necp_client_flow_registration`, а не единичный баг.

**Нюанс из бинарника** (см. IPHONE_KERNEL_GHIDRA_REPORT.md): destroy зануляет
`registration->client` до free → эксплуатация требует reclaim с угаданным указателем
client; при успехе — контролируемый `copy_flow_stats` по поддельному flow_list =
kernel read с copyout.

## 4. Эвристический сканер (1046 функций)

199 срабатываний, но с высоким уровнем шума (честная оценка):
- **P1 (stack-copy)**: 57 — в основном false positive (3-аргументные helper'ы не являются memcpy).
- **P3 (lock imbalance)**: 134 — шум (unlock-вызовы безымянны, regex их не видит).
- **P2 (user boundary)**: 7 инвентаризированных copyin/copyout-функций ядра
  (if_redirect, in6p_route, inp_route, ip_fwd_route, netagent, sooptcopyin_bindtodevice) —
  карта точек входа пользовательских данных, полезна для целевого аудита.
- **P4**: 1 кандидат — `UsbUserClientBufferAllocations` (IOUSBHostFamily) — mul→alloc,
  требует ручной проверки.

Декомпиляции AVE2 (438 функций, включая `HEVC_Slice`, `Process`, `ProcessIntr_OutputData`),
IOUSBHostFamily (137), AGXG18P (32), IOSurface (84), Skywalk (34) лежат в `decomp_bulk/`
и готовы к ручному ревью — это основной фонд для следующих находок.

## 5. Файлы

- `fetch_kernelcache.py`, `split_fileset.py`, `build_funcdb.py`, `global_naming.py`,
  `build_targets.py`, `scan_decomp.py` — конвейер (переиспользуемый на других версиях/устройствах)
- `kext_stats.json`, `func_names.json`, `decomp_targets.json`, `scan_findings.json` — данные
- `decomp_bulk/` — 1046 декомпилированных функций
- `ghidra_proj/iPhone2652`, `ghidra_kexts/Kexts` — Ghidra-проекты

## 6. Следующие шаги (по ROI)

1. **Репорт в Apple по necp-кластеру**: 5 действий, один корень. До отправки —
   динамическая проверка на девайсе (джейлброкен/отладочный билд нужен).
2. **Ручное ревью `HEVC_Slice` и `Process` в AVE2** — парсер битстрима, remote-поверхность;
   декомпиляция уже готова.
3. **Проверить `UsbUserClientBufferAllocations`** (P4-кандидат, USB user client).
4. **Прогнать конвейер на diff 26.5.1→26.5.2** — патчи покажут, что Apple закрыла
   (обучение + sibling-варианты рядом).
5. Расширить именование: recovery через C++ vtable-строки (typeinfo) для FairPlayIOKit,
   где os_log-строк почти нет.
