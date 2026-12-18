# DirtyWrap — Go port & tooling for CVE-2026-145930

> ⚠️ **Только для авторизованного тестирования, лабораторных стендов и CTF.**
> Эксплойт перезаписывает page cache setuid-бинарников и даёт локальный root; запускать
> его можно только на своих системах или по письменному разрешению.

Go-порт публичного proof-of-concept **CVE-2026-145930 «Dirty Wrap»** (kTLS: устаревший
курсор `sg.curr` после `sk_msg_clone()` → `send()` оборачивает кольцо `sk_msg` и пишет
в page-cache страницы, добавленные `splice()`; Linux 4.20 `d829e9c4112b` → 7.4-rc6,
фикс `80a141905909`, стабильные 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 / 7.4-rc6).

Оригинал: <https://agus.red/DirtyWrap> · <https://github.com/AgusNicco/DirtyWrap> ·
<https://www.cve.org/CVERecord?id=CVE-2026-145930>

## Что в репозитории

- `DirtyWrap_astra.py`, `DirtyWrap_hardened.py` — **доработанные** Python-версии оригинального
  `DirtyWrap.py` (© 2026 Juan Agustin Niccolini, MIT):
  - `DirtyWrap_astra.py` — ELF64-валидация, трансляция `e_entry` в файловое смещение через PT_LOAD
    (работает и на ET_EXEC/non-PIE, например `su` в Astra Linux), PN_XNUM, проверки коротких чтений;
  - `DirtyWrap_hardened.py` — всё из astra + размер страницы из ядра (`os.getpagesize()`),
    проверка `e_machine`/архитектуры хоста, предупреждение об отсутствии setuid, `DIRTYWRAP_TARGET`,
    парсинг ELF вынесен в `resolve_entry_offset()`.
- `upstream/DirtyWrap.py`, `upstream/README.md` — оригинал с апстрима для сравнения
  (<https://github.com/AgusNicco/DirtyWrap>, © 2026 Juan Agustin Niccolini, MIT): hardcode `/bin/su`,
  `entry_off = e_entry` (только PIE), страница 4096, без ELF-валидации.
- `go/` — порт на Go (только стандартная библиотека, без cgo → статический бинарник Linux x86-64):
  - `go/astra/main.go` — точный порт `DirtyWrap_astra.py`;
  - `go/hardened/main.go` — порт `DirtyWrap_hardened.py` + доработки:
    - поиск и перебор setuid-root ELF64-целей (`-target auto`: preferred-список + обход ФС с фильтром
      по читаемости и ELF-валидацией), `-list`;
    - поиск shell (`/bin/sh` → dash → bash → zsh → busybox, `-shell PATH`);
    - самоочищающийся shellcode: после `setuid(0)` выполняется `dd iflag=nocache`
      (fadvise DONTNEED только для цели), `rmmod` автозагруженных модулей, затем интерактивный шелл;
      `-no-clean` возвращает оригинальный 34-байтный payload, `-restore` — точечный сброс page cache;
    - `-cmd "CMD"` — неинтерактивное выполнение команды от root;
    - `-sched` — цели, которые root запускает по cron/systemd-таймеру (читаемые ELF), с `-cmd`;
    - `-max-stall N`, откат кандидата при неудаче, тихий `aa-exec` (только при AppArmor-ограничении userns),
      понятная диагностика, если kTLS недоступен;
  - `go/README.md` — подробная документация: флаги, разбор ограничений, диагностика;
  - `go/build.sh`, `go/build_garble.sh` — сборка (обычная и обфусцированная через garble).

## Сборка

```sh
cd go
sh build.sh            # обычная статическая сборка (astra + hardened)
sh build_garble.sh     # скрытная сборка через garble: -literals -tiny -seed=random
```

Кросс-компиляция (GOOS=linux GOARCH=amd64 CGO_ENABLED=0) работает из Windows/Linux/macOS.
Проверено на Go 1.27.5 + garble v0.18.0.

## Использование (hardened)

```sh
./dw_hardened                                   # auto: читаемые setuid-root ELF (su, passwd, ...)
./dw_hardened -list                             # показать setuid- и расписанные цели
./dw_hardened -target /usr/bin/passwd           # конкретная цель
./dw_hardened -restore [-target PATH]           # сбросить page cache (FADV_DONTNEED)
./dw_hardened -cmd "cp /bin/bash /var/tmp/.r; chmod 4755 /var/tmp/.r"
./dw_hardened -sched -cmd "id -un > /tmp/o"     # цель — читаемый ELF из cron/systemd-таймера
./dw_hardened -shell /usr/bin/bash              # переопределить shell
```

## Что нужно для срабатывания (важно)

1. **Загружен `tls` и ULP `tls` доступен сокету.** В ядре ≤ 6.6 `tcp_set_ulp()` вызывает
   `request_module("tcp-ulp-tls")` только при `capable(CAP_NET_ADMIN)` в initial user namespace,
   поэтому непривилегированный `setsockopt(TCP_ULP,"tls")` сам модуль не грузит. Порт сначала пробует
   прямое подключение, затем оригинальный трюк `unshare -Urn ... type bond` (bonding → tls).
   Если user namespaces выключены (`user.max_user_namespaces=0` / `unprivileged_userns_clone=0`)
   **и** `tls` не загружен — примитив недоступен, хост этим CVE не эксплуатируется.
2. **Цель читаема пользователем (`o+r`).** Многие ужесточённые дистрибутивы ставят setuid-бинарникам
   режим `4711` (execute-only) — тогда берутся только читаемые setuid-root файлы (или ELF из `-sched`).
3. Root должен запустить подменённый ELF: для setuid-цели порт делает это сам, для `-sched` — ждём
   срабатывания cron/systemd-таймера.

Подробности и разбор: [`go/README.md`](go/README.md).

## Проверка

Лабораторный стенд: Kali Linux, ядро 7.2.15+kali-amd64, обычный пользователь uid 1000 →
`uid=0(root)`, после эксплуатации page cache цели восстанавливается автоматически, модули `tls`/`bonding`
выгружаются. Проверены `-list`, `-cmd`, `-sched` (cron сработал через 6 с), `-restore`, `-shell bash/busybox`.

## Credits

- **Juan Agustin Niccolini** — автор Dirty Wrap, оригинального PoC (`DirtyWrap_astra.py`,
  `DirtyWrap_hardened.py`) и фикса.
- **Kyle Zeng**, **Eddy Tsalolikhin** — независимо сообщили о проблеме (credits в CVE-2026-145930).
- Go-порт и доработки — [durck](https://github.com/durck).

## License

MIT — см. [LICENSE](LICENSE).
