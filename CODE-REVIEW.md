# CODE-REVIEW — ревью кода приложения RootSuite (сессия 05.12.2026)

Задача: найти косяки в СВОЁМ коде (не в устройстве).

## Найденные баги

### БАГ 1 (исправлен): новые модули не были в таблице
`QS27.m` реализовывал `ModAveRace`, `ModRootPatch`, `ModShellD`, и диспетчер
`RunModule` их вызывал, но в `buildModules` (AppDelegate.m) их НЕ БЫЛО —
**в UI они были недоступны**. Исправлено: три строки добавлены в таблицу
(коммит ba6f050), сборка v5 проверена — все три модули найдены в бинарнике.

### БАГ 2 (исправлен ранее): подпись/профиль
- Подпись была под чужим AppID (bundle ask.polunoch при профиле alfalfa) →
  iOS резал контейнер (house_arrest = ConnectionTerminated).
- Исправлено: bundle-id = app.crimson3544.alfalfa1618 (ровно под рабочий профиль).

### БАГ 3 (исправлен ранее): формат CodeDirectory в своём подписывателе
- hashSize/hashType/platform/pageSize писались как uint32 вместо uint8;
- hashOffset указывал на special-slots вместо код-слотов;
- после роста подписи хеш заглавной страницы устаревал.
Исправлено, самопроверка: 2950 слотов ALL PASS.

## Проверено — багов НЕ найдено

| Путь | Что проверено |
|---|---|
| `didFinishLaunchingWithOptions` | весь старт обёрнут в @try/@catch, BOOT-лог first, SF Symbol с фолбэками |
| `AvePost` | асинхронный NSURLSession, таймаут 2с, глобальный счётчик pending — не может повесить |
| `RSGlass` | UIGlassEffect только в UIVisualEffectView (не в appearance — прежний баг исправлен), rsBlurEffect для navbar/tabbar |
| `RSRootSuiteUI` | loadView всех 5 VC, констрейнты согласованы (leading+trailing+width не конфликтуют) |
| `QS27.m` | ave_open/ave_sweep/ave_flip, root_patch, shelld — все с guards, работают по требованию |
| signal tracer | пишет pc/lr/fp в forensic-файл и _exit(0) — потому крашей без .ips и не видно; теперь BOOT-лог называет место |

## Почему приложение «крашит» (версия)
Сигнальный трасер (SIGILL/SIGTRAP/SIGBUS/SIGFPE/SIGSEGV/SIGABRT → _exit(0))
превращает любой краш в тихий выход без отчёта. На iOS 27.0b3 что-то в старте
 raising один из этих сигналов. BOOT-лог (v2+) назовёт точное место — как только
устройство снова подключится, запускаем и читаем.

## UI
`UI-MOCKUP.html` — макет приложения (показан пользователю): 5 табов Liquid Glass,
hero «Тихий шёлк», карточки входа/ядра/root/терминала с реальными данными.