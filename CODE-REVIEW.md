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

## Почему приложение «крашит» — НАЙДЕНО ОКОНЧАТЕЛЬНО (v7, коммит 9f1c1d5)

**Консоль процесса** (`pymobiledevice3 developer dvt launch <bundle> --stream`,
iOS 17+ userspace tunnel) выдала дословно:

```
*** Terminating app due to uncaught exception 'NSInvalidArgumentException',
reason: '-[NSURLSession initWithConfiguration:delegate:delegateQueue:]:
         unrecognized selector sent to instance 0x10587bf20'
```

### Баг: в AvePost вызывался несуществующий метод (AppDelegate.m:208)
```objc
// БЫЛО (краш):
g_postSession = [[NSURLSession alloc] initWithConfiguration:cfg
                                                 delegate:nil delegateQueue:nil];
// СТАЛО:
g_postSession = [[NSURLSession sessionWithConfiguration:cfg
                                               delegate:nil delegateQueue:nil] retain];
```
У `NSURLSession` есть **только классовые фабрики** `+sessionWithConfiguration:...`
— публичного инициализатора `-initWithConfiguration:delegate:delegateQueue:` нет.

### Почему это давало именно ту картину, что мы наблюдали
1. Первый же `AvePost(@"BOOT begin")` в `didFinishLaunching` (строка ~380) →
   NSInvalidArgumentException.
2. Исключение не в @try/@catch → `NSSetUncaughtExceptionHandler(rsCrashHandler)`
   → а он **сам зовёт AvePost** → тот же вызов → исключение **внутри обработчика**
   → рантайм-аборт → SIGABRT.
3. Мой сигнальный трассер (SIGILL/SIGTRAP/SIGBUS/SIGFPE/SIGSEGV/SIGABRT →
   `_exit(0)`) → процесс умирает **добровольно**.
4. Syslog подтверждает: `SpringBoard: Process exited: <RBSProcessExitContext| voluntary>`
   через **49 мс** после старта, `.ips` не создаётся вовсе, amfid подпись
   принимает («11149 signing bytes in 6 blob(s)»), Jetsam/watchdog — нет.
5. UI не строится никогда → поэтому «приложение не открывается вообще».
6. BOOT-лог не долетал, потому что **сам POST-механизм был сломан**.

### Что ещё исправлено в v7
- `rsCrashHandler` больше не зовёт AvePost — пишет в forensic-файл **и в stderr**
  (консоль `--stream` видит причину даже если упал POST);
- `AveLog` дублирует каждую строку в stderr — лог живёт в консоли;
- `AvePostSync` теперь шлёт только на 127.0.0.1 с таймаутом 1.5 с (было 4×2 с
  синхронно на главном потоке — простой запуска до 8 с, риск watchdog).

## Баг 4 (v8): висячий указатель в `_cards` — краш при ЛЮБОМ тапе по модулю

Консоль (`dvt launch --stream`) после установки v7:

```
'-[_UICustomTraitStorage objectForKeyedSubscript:]: unrecognized selector'
5  RootSuite  0x104998e5c  -[RSExploitResearchVC toggle:] + 140
```

**Root cause:** `RSRootSuiteUI.m:336`
```objc
_cards = [NSMutableDictionary dictionary];   // autoreleased → сырой ivar без retain
```
Сборка идёт **без ARC**. Авторелиз-пул дренится → `_cards` — висячий указатель →
память переиспользуется UIKit под `_UICustomTraitStorage` → `objectForKeyedSubscript:`
уходит чужому объекту. В том же файле про это прямо предупреждают для `g_log`
(«+1: survives the pool drain») — для `_cards` забыли. Поэтому **любой** тап по
карточке модуля (не только «AVE race») ронял приложение.

**Исправлено:**
- `_cards = [[NSMutableDictionary alloc] init]` (+1);
- ещё 5 сырых ivar'ов с авторелиз-объектами (`_rootPill`, `_runButton`,
  `_runCountLabel`, `_statusLabel`, `_countLabel`) — обёрнуты в `retain`;
- **все UI-экшены** (`toggle:`, `phase:`, `runChain` ×2, `showLog` ×2,
  `refreshTail`) обёрнуты в @try/@catch — исключение из UIKit-коллбка больше
  не может убить процесс, оно именуется в консоли;
- `toggle:` дополнительно проверяет `b` и `NSNotFound`.

## Баг 5 (v9): не-ASCII в строковом литерале → литерал МОЛЧА исчезает из бинарника

При проверке v9 в бандле нашлись все строки модуля QuickLook, **кроме одной**:
`@"QL: presented crash_shading_type5.pdf — the extension renders it now"`.
Сборка при этом проходит успешно — ни ошибки, ни предупреждения.

Единственное отличие этой строки от остальных: в ней был **em-dash (U+2014)**
внутри литерала. После замены на ASCII-дефис литерал появился в бинарнике
(проверено: `QL: presented crash_shading_type5.pdf` PASS).

**Правило, вытекающее для этого проекта:** в `Sources/*.m` строковые литералы —
только ASCII. В комментариях не-ASCII допустим (препроцессор их вырезает), а в
литералах — нет. Сборка через `scripts/build.sh` (clang, `-target
arm64-apple-ios15.0`, без `-fexec-charset`) такие литералы теряет безмолвно,
поэтому любой лог/ключ, по которому потом ищут в бинарнике, надо держать ASCII.

### Проверено, чисто
RSGlass (`instancesRespondToSelector:` guard для UIGlassEffect), все
`[[X alloc] initWith...]` в RSRootSuiteUI/RSGlass — легитимные UIKit-инициализаторы.

Пользователь нашёл первым: в бандле лежат `fakerw.js`, `scribble.js`,
`libclient/libexports.dylib` и 256 PDF — то есть приложение НЕ просто UI, а
носитель эксплойт-скриптов. Кран — не в UI, а в скрипте.

### Механизм (три способа убить процесс, все в fakerw.js)
Скрипт запускается модулем «JSC fake-object R/W» (`RootPaths2.m: ModJscFakeRW`
→ `RunJSBigStack(src, 240)` — на отдельном потоку с БОЛЬШИМ стеком).

1. **Переполнение стека (главная причина).** `for (let i = 0; i < 10000; i++) rec(i);`
   — рекурсия глубиной до 9999 кадров. На обычном потоке JSC бросает catchable
   RangeError, но на КАСТОМНОМ потоку с большим стеком JSC не знает реальный
   размер стека → проверка пропускает → настоящее переполнение → **SIGSEGV** →
   сигнальный трасер приложения → `_exit(0)` → тихий выход БЕЗ .ips.
   (В scribble.js это уже было сделано правильно: `rec(800)` в try/catch.)
2. **Jetsam.** `new ArrayBuffer(0x800000)` (8 МиБ) в цикле до 5 раз, внутри
   охоты на 10000 итераций → десятки ГБ алокаций → системное дозапоминание.
3. **Watchdog.** `for (let i = 0; i < 1e6; ++i)` (миллион итераций) × 1000
   вызовов foo() → главльный поток не отвечает → kill по watchdog.

### Исправлено (v6, коммит 343e6dc)
- `rec()` — жёсткий кап 300 + `recSafe()` в try/catch (как в scribble.js);
- аллокации — кап 2 × 512 КиБ вместо 8 МиБ;
- busy-loop — 20000 вместо 1e6;
- весь скрипт обёрнут в try/catch с `out.fatal` — ничего не выходит наружу.
Логика эксплойта (UAF-триггер, sid-скан, запись длины TypedArray) не тронута.
Проверено в бандле: `REC_MAX = 300` ✓, `recSafe` ✓, старого цикла нет ✓.

## UI
`UI-MOCKUP.html` — макет приложения (показан пользователю): 5 табов Liquid Glass,
hero «Тихий шёлк», карточки входа/ядра/root/терминала с реальными данными.