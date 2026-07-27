# Бинарная верификация FINDING 1 на kernelcache iPhone (iOS 26.5.2)

**Дата:** 2026-07-25
**Объект:** `kernelcache.release.v54` из IPSW iPhone18,2_26.5.2_23F84 (iPhone 17 Pro Max)
**Инструменты:** частичная загрузка IPSW по HTTP Range (11.3 ГБ → 22 МБ), IMG4/LZFSE-распаковка (pyliblzfse),
поиск функций через os_log-строки + ADRP/ADD-скан (Python), декомпиляция Ghidra 12.1.2 headless.

## Артефакты

| Файл | Описание |
|---|---|
| `kernelcache.release.v54` | Исходный IMG4 из IPSW (22 МБ, IM4P/krnl, KernelManagement_host-487.100.11) |
| `kernelcache.macho` | Распакованный arm64e MH_FILESET, 72.6 МБ, **298 fileset-записей** (совпадает с рекон-отчётом) |
| `find_necp.py` / `necp_funcs.json` | Локализация функций: строка → vmaddr → ADRP/ADD-xref → LC_FUNCTION_STARTS |
| `ghidra_proj/iPhone2652` | Ghidra-проект (импорт с fixup 565 216 chained pointers) |
| `decomp/*.c`, `decomp/*.asm` | Декомпиляция 6 necp-функций |

## Адреса функций (com.apple.kernel, iOS 26.5.2)

| Функция | Адрес |
|---|---|
| necp_open | 0xfffffe000a99d3dc |
| necp_client_action (диспетчер) | 0xfffffe000a99ee58 |
| necp_destroy_client_flow_registration | 0xfffffe000a99ea04 |
| necp_client_remove_flow | 0xfffffe000a9a24b0 |
| necp_client_get_flow_statistics | 0xfffffe000a9a61b0 |
| necp_client_copy_flow_stats | 0xfffffe000a9a6698 |

Kernel function starts всего: 21 133.

## Вердикт: паттерн FINDING 1 ПРИСУТСТВУЕТ в iPhone-ядре, но с сужающим нюансом

### Подтверждённая структура гонки

**T1 — `necp_client_get_flow_statistics` (action 0x1b):**
1. FD-lock (fast-path mutex: owner-поле `param_1+0x50`)
2. `uVar4 = find_flow(...)` — registration из дерева
3. `lVar5 = *(uVar4 + 0x88)` — чтение registration->client (под FD-lock, валидно)
4. retain(client)
5. **FD-UNLOCK**
6. CLIENT-lock (`lVar5+0x30`)
7. **re-check `*(uVar4 + 0x88) == lVar5`** ← чтение потенциально освобождённой памяти
8. `copy_flow_stats(*(uVar4 + 0x90), ...)` → copyout в юзерспейс
9. release(client)

**T2 — `necp_client_remove_flow` (action 0x12):**
1. FD-lock → поиск по UUID → удаление из 2 деревьев (global + client)
2. retain(client) под client-lock
3. **FD-UNLOCK**
4. CLIENT-lock → revalidate → **`necp_destroy_client_flow_registration`**
5. destroy: `*(registration + 0x88) = 0` → **free в kalloc_type-зону** (view @ 0xfffffe0007d9ca40)

Оба действия — через один и тот же fd, единый MACF-gate (`func_ae9a804`) перед switch
в `necp_client_action`. Окно гонки: T1 между шагами 5 и 6, пока T2 выполняет destroy+free.

### Нюанс, сужающий эксплуатацию (новое знание из бинарника)

Destroy **зануляет registration->client (+0x88) ДО free**. Поэтому:
- UAF-read без groom'а → читает 0 → re-check проваливается → deref не происходит. Безвредно.
- Для прохождения re-check нужен **heap groom**: слот registration должен быть
  перераспределён объектом, где по смещению 0x88 лежит точное значение указателя client.
- Если re-check пройден — `*(uVar4 + 0x90)` (flow_list) атакующе-контролируем →
  `copy_flow_stats` разыменовывает его и копирует статистику в юзерспейс →
  **контролируемый kernel read с copyout = info-leak примитив**.

Итог: уязвимость жива, но из «чистый UAF-read» превращается в
«UAF re-check bypass через reclaim + угадывание/предсказание адреса client-объекта».
Спрей client-объектов (много necp_fd на один процесс) делает адреса предсказуемыми —
стандартная техника; оценку 6.5/10 на iOS стоит скорректировать до ~4.5–5/10,
но класс остаётся bounty-уровня (непривилегированный доступ предположительно сохранён).

### Замеченные митигации в бинарнике

- `-fbounds-safety` traps (`SoftwareBreakpoint 0x5519`) перед арифметикой на registration-пойнтерах
- kalloc_type-зоны (отдельный view на registration — type isolation)
- arm64e/PAC (cpusubtype 0xc0000002), Ghidra подхватила chained pointers fixup

## Следующие шаги

1. **Sibling-функции**: прогнать `find_necp.py`-метод на остальные case-обработчики
   (0xa9a0894, 0xa9a0d80, 0xa9a1294, 0xa9a293c и т.д. — адреса уже видны в диспетчере)
   и искать тот же паттерн «find под FD-lock → use после unlock».
2. **PoC-план**: один процесс, 2 потока, один necp fd; T1 в цикле action 0x1b,
   T2 — add_flow/remove_flow (0x12) + спрей аллокаций размера registration (~0xc8+ байт).
   Нужен реальный девайс/отладочный билд — на этой машине только статика.
3. **AppleAVE2**: entry @ fileoff 0x246600 есть в этом же kernelcache — готов к
   function-level реверсу тем же конвейером (Ghidra-проект уже собран).
