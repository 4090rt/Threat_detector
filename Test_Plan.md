# План написания тестов

## Приоритеты
Тестировать в первую очередь то, что имеет наибольшую вероятность ошибок:
1. Парсеры JSON ответов API (самое критичное)
2. Фабрика команд SQL (уже покрыта тестами TestFabric)
3. Консольный вывод (если возможно)
4. Сохранение в БД (INSERT + SELECT)
5. Интеграционные тесты (команды /domain и /url)

## 1. Тесты парсеров (высокий приоритет)

### VirusTotal Domain (`ParserVirusTotalDomain.cs`)
- [ ] Полный JSON с репутацией, статистикой, категориями
- [ ] Минимальный JSON (только id и reputation)
- [ ] Пустой JSON (ожидается пустая модель без исключения)
- [ ] Некорректный JSON (ожидается пустая модель, не выбрасывается исключение)

### MetaDefender Domain (`ParseMetaDefenderDomainTest.cs`)
- [ ] Полный JSON с whois и lookup_results
- [ ] JSON только с address (без lookup_results/whois) — проверка IsNotFound / пустые поля
- [ ] Пустой JSON

### URLhaus Domain (`ParserURLHausDomain.cs`)
- [ ] Полный JSON с query_status: ok, hosts, urls
- [ ] JSON только с query_status: no_results (без остальных полей) — исправленный случай
- [ ] Пустой JSON

### URL parsers (при создании)
- [ ] Те же сценарии, что для доменных парсеров

## 2. Тесты фабрики команд (`TestFabric.cs`)
Уже созданы 16 тестов:
- [ ] CreateTable для всех 3 таблиц источников + DomainGeneral
- [ ] Insert для всех 3 таблиц + DomainGeneral + MainTable
- *Выполнено.*

## 3. Тесты сервиса сохранения (средний приоритет)
- [ ] Сохранение полного цикла: 3 источника → общая таблица + 3 дочерние
- [ ] Сохранение когда один источник не вернул данные (FK = NULL)
- [ ] Удаление старой записи при повторном вызове того же домена
- [ ] Проверка внешних ключей (FK constraint)

## 4. Тесты SELECT-запросов (средний приоритет)
- [ ] `GetDomainChecks(string domain)` — все проверки домена
- [ ] `GetDomainCheckById(int id)` — конкретная операция
- [ ] `GetLatestByDomainAndSource` — последняя проверка по источнику
- [ ] `GetExpiredChecks()` — записи старше 7 дней

## 5. Интеграционные тесты (высокий приоритет)
- [ ] Команда `/domain mooo.com` — все три источника отработали, данные в консоли
- [ ] Команда `/url example.com` — все три источника отработали, данные в консоли
- [ ] Кэш: повторный вызов того же домена берёт данные из БД (если реализовано)
- [ ] Удаление устаревших записей (TTL 7 дней)

## Как запускать тесты
```bash
dotnet test "C:\пргаграмерование\Threat_detector\Threat_detector.Tests\Threat_detector.Tests.csproj"
```
Или для конкретного класса:
```bash
dotnet test "C:\пргаграмерование\Threat_detector\Threat_detector.Tests\Threat_detector.Tests.csproj" --filter "FullyQualifiedName~TestFabric"
```

## Структура тестового проекта
```
Threat_detector.Tests/
├── Parsers/
│   ├── ParserVirusTotalDomain.cs
│   ├── ParseMetaDefenderDomainTest.cs
│   ├── ParserURLHausDomain.cs
│   └── (будущие: ParseVirsutTotalUrl.cs, ParseMetaDefenderUrl.cs, ParseUrlhausUrl.cs)
├── TestFabricComand/
│   └── TestFabric.cs
└── Threat_detector.Tests.csproj
```

## Критерии готовности
- Все тесты парсеров проходят (0 неудач)
- Все тесты фабрики проходят (0 неудач)
- Тесты сохранения и выборки из БД проходят
- Интеграционные тесты команд `/domain` и `/url` проходят

