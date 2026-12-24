# План реализации проверки URL

## Текущее состояние (уже готово)
- HTTP-клиенты для VirusTotal, MetaDefender, URLhaus (домены)
- Парсеры для доменов (ParseVirsutTotalDomain, ParseMetaDefenderDomain, ParseUrlhausDomain)
- Плоские модели ParsedDomainData, ParsedMetaDefenderData, ParsedUrlhausData
- Консольный вывод через DomainConsoleWriter
- SQLite базы данных с таблицами DomainChecks_VirusTotal, DomainChecks_MetaDefender, DomainChecks_URLhaus, DomainGeneral
- appSettings.json содержит секции для URL проверки (VirusTotal_Url_CheckURL, MetaDefender_Url_CheckMetaDefender, URLhaus_Url_CheckURL)
- Модели конфигурации для URL (VirusTotalUrlCheck, MetaDefenderUrlCheck, URLhausUrlCheck)

## Этап 1: Плоские модели для URL
Создать `ParsedUrlData.cs` в `DatamModel\ParsedData\`:
- Поля: Url, Source, ThreatType, ThreatScore, FirstSeen, LastSeen, Status, Categories (JSON), Tags (JSON), RawJson (JSON)
- Метод ToString() для отладки

## Этап 2: Модели парсинга JSON для URL (вложенные)
В `DataModelParsingDomain\`:
- `VirusTotalUrlResponse` — данные VirusTotal по URL
- `MetaDefenderUrlDomainResponse` — данные MetaDefender по URL
- `UrlhausUrlDomainResponse` — данные URLhaus по URL

## Этап 3: HTTP-клиенты для URL
В `HTTPClient\DomainCheck\` (или отдельная папка `HTTPClient\UrlCheck\`):
- `VT_UrlGet.cs` — GET запрос к VirusTotal API по URL
- `MT_UrlGet.cs` — GET запрос к MetaDefender API по URL
- `UH_UrlPost.cs` — POST запрос к URLhaus API по URL
- Каждый возвращает `Task<ReadOnlyMemory<byte>>`
- API-ключи берутся из `appSettings.json` (CheckUrl разделы)
- Polly retry/timeout/circuit breaker (как у доменных клиентов)

## Этап 4: Парсеры для URL
В `Parsers\ParseDomainRequest\`:
- `ParseVirsutTotalUrl.cs` — десериализация JSON → ParsedUrlData
- `ParseMetaDefenderUrl.cs` — десериализация JSON → ParsedUrlData
- `ParseUrlhausUrl.cs` — десериализация JSON → ParsedUrlData
- Обработка пустого/минимального ответа (ресурс не найден)

## Этап 5: Таблицы БД для URL
В `DataBase\CreateTables\`:
- `UrlChecks_VirusTotal` — поля из ParsedUrlData + Id
- `UrlChecks_MetaDefender` — поля из ParsedUrlData + Id
- `UrlChecks_URLhaus` — поля из ParsedUrlData + Id
- `UrlGeneral` — общая таблица:
  - `Id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `Url TEXT NOT NULL`
  - `CheckedAt DATETIME DEFAULT CURRENT_TIMESTAMP`
  - `VirusTotalID INTEGER REFERENCES UrlChecks_VirusTotal(Id)`
  - `MetaDefenderID INTEGER REFERENCES UrlChecks_MetaDefender(Id)`
  - `URLHausID INTEGER REFERENCES UrlChecks_URLhaus(Id)`
- Добавить в FabricCommand.cs команды создания и вставки

## Этап 6: Методы вставки (Insert)
В `DataBase\InsertRequests\`:
- `InsertVirsutTotalUrl.cs` — возвращает `long?` (Id)
- `InsertMetaDefenderUrl.cs` — возвращает `long?`
- `InsertUrlhausUrl.cs` — возвращает `long?`
- `InsertUrlGeneral.cs` — вставка в общую таблицу с 3 FK

## Этап 7: Сервис сохранения URL (`UrlCheckService`)
- Метод `SaveUrlCheckResult(string url, ParsedUrlData vt, ParsedUrlData md, ParsedUrlData uh)`
- Последовательная вставка: сначала дочерние таблицы (получаем Id), потом `UrlGeneral` с FK
- Транзакция (всё или ничего)
- Регистрация в DI: `servise.AddTransient<UrlCheckService>()`

## Этап 8: Интеграция в Program.cs
- Добавить `using` для новых парсеров и сервиса
- Зарегистрировать все сервисы в DI
- Добавить обработку команды `/url <адрес>` в консоли
- Вызов сервиса сохранения после парсинга всех трёх источников

## Этап 9: Вывод в консоль
- Добавить методы в `DomainConsoleWriter.cs` (или создать `UrlConsoleWriter.cs`)
- Вывод: `[VirusTotal] URL — статус, угроза, оценка`, `[MetaDefender] URL — детекты, источники`, `[URLhaus] URL — статус, теги`

## Этап 10: Тестирование URL
- Тесты для парсеров URL (JSON с полными данными и с `query_status: no_results`)
- Тесты для сервиса сохранения URL
- Интеграционный тест: команда `/url example.com`

## Критерии готовности
- Команда `/url <адрес>` работает без исключений
- Данные от всех трёх API выводятся в консоль
- Данные сохраняются в SQLite таблицы `UrlGeneral` + дочерние таблицы
- ExpiresAt устанавливается на +7 дней
- Записи старше 7 дней удаляются автоматически (если реализовано)

