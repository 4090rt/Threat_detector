# Threat_detector

Консольное приложение для проверки доменов на наличие угроз через несколько внешних источников (VirusTotal, MetaDefender, URLhaus) с сохранением результатов в локальную базу данных SQLite.

## Текущий функционал

### Проверка доменов
- Команда `/domain <домен>` — запускает параллельную проверку домена через три источника:
  - **VirusTotal** — репутация, статистика детекций, WHOIS, регистратор, категории, DNS-записи, RDAP
  - **MetaDefender** — оценка Sources, benign/не обнаружено, WHOIS (регистратор, даты,ネ임серверы)
  - **URLhaus** — статус запроса, найденные URL, угрозы, теги, Spamhaus/SURBL

### Вывод в консоль
- Красивый цветной вывод с разделением по источникам
- Отображение репутации, количества детекций, регистратора, дат создания/истечения
- Отображение источников угроз и категорий

### База данных (SQLite)
- Локальное хранение результатов проверок
- Общая таблица `DomainGeneral` с внешними ключами на таблицы источников
- Дочерние таблицы: `DomainChecks_VirusTotal`, `DomainChecks_MetaDefender`, `DomainChecks_URLhaus`
- Автоматическое удаление записей старше 7 дней (TTL)
- Транзакции при сохранении данных (всё или ничего)

### HTTP-клиенты
- Настроены с базовыми адресами из `appSettings.json`
- Политики устойчивости (Polly): таймауты, повторные попытки (WaitAndRetry), circuit breaker
- Заголовки авторизации (API-ключи) передаются в запросах

## Архитектура

```
Threat_detector/
├── Program.cs                      — точка входа, консольный ввод, DI
├── Parsers/ParseDomainRequest/     — парсеры ответов API (VirusTotal, MetaDefender, URLhaus)
├── HTTPGetRequest/                 — HTTP GET запросы (VirusTotal, MetaDefender)
├── HTTPPostRequest/                — HTTP POST запросы (URLhaus)
├── HTTPClient/                     — настройка HttpClient с Polly
├── DatamModel/
│   ├── ParsedData/                 — плоские модели для работы внутри приложения
│   └── DataModelParsingDomain/     — вложенные модели для парсинга JSON
├── DatamModel\DataModelJsonAppSettings\  — модели конфигурации из appSettings.json
├── DatamModel\ParsedData\          — плоские модели (ParsedDomainData, ParsedMetaDefenderData, ParsedUrlhausData)
├── ConsoleOutput\                  — красивый вывод в консоль (DomainConsoleWriter)
├── DataBase/
│   ├── CreateTables/               — создание таблиц SQLite
│   ├── InsertRequests/             — вставка данных в БД
│   └── PoolConnection/             — пул соединений SQLite
└── JsonSettingsMap\                — чтение и кэширование appSettings.json
```

## Конфигурация (appSettings.json)

Файл должен находится в корне проекта `Threat_detector\appSettings.json`:

```json
{
  "App": {
    "VirsuTotal_URL": {
      "VirsuTotal_Url_CheckedDomain": {
        "domain": "https://www.virustotal.com/api/v3/domains/",
        "Auth_Key": "ВАШ_VIRUSTOTAL_API_KEY"
      }
    },
    "MetaDefender_URL": {
      "MetaDefender_Url_CheckedDomain": {
        "domain": "https://api.metadefender.com/v4/domain/",
        "Auth_Key": "ВАШ_METADEFENDER_API_KEY"
      }
    },
    "URLhaus_URL": {
      "URLhaus_Url_CheckDomain": {
        "domain": "https://urlhaus-api.abuse.ch/v1/host/",
        "Auth_Key": "ВАШ_URLHAUS_API_KEY"
      }
    }
  }
}
```

## Команды

| Команда | Описание |
|---------|----------|
| `/domain <домен>` | Проверить домен через все три источника |
| `/exit` | Завершить работу приложения |

## Планы на будущее

### Ближайшие
- **Реализация полного цикла сохранения в БД** — вставка в дочерние таблицы → получение `Id` → вставка в общую таблицу `DomainGeneral` с внешними ключами
- **Логика кэша** — перед HTTP-запросом проверять БД на наличие неистекшей записи (TTL 7 дней)
- **Выборка из БД** — `SELECT` по домену, по источнику, удаление устаревших записей
- **Тестовый проект** (`Threat_detector.Tests`) с xUnit, Moq

### Дальнейшие
- **Проверка URL** — по аналогии с доменами, отдельные HTTP-клиенты, парсеры, таблицы `UrlChecks_*`
- **Проверка файлов** — загрузка файла и проверка через VirusTotal/MetaDefender
- **Новые источники** — добавление дополнительных провайдеров угроз без изменения основной архитектуры
- **Общий интерфейс** `ICheckController<T>` для доменов, URL и файлов

## План на завтра

### 1. Получение данных из БД и маппинг в модели
   - Метод `SELECT` из общей таблицы `DomainGeneral` по `DomainName`
   - Получение внешних ключей `VirusTotalID`, `MetaDefenderID`, `URLHausID` из записи
   - Отдельные `SELECT` в дочерние таблицы (`DomainChecks_VirusTotal`, `DomainChecks_MetaDefender`, `DomainChecks_URLhaus`) по каждому `Id`
   - Приведение результатов к плоским моделям: `ParsedDomainData`, `ParsedMetaDefenderData`, `ParsedUrlhausData`
   - Создание вспомогательного класса для получения и приведения данных (например, `DomainCheckReader` или `DatabaseReader`)

### 2. Логика кэша перед HTTP-запросом
   - Перед отправкой HTTP проверять БД: если запись есть и не истекла (TTL 7 дней) — предлагать использовать кэш или запросить свежие данные
   - Если кэша нет — выполнять HTTP-запросы к трём источникам

### 3. Сохранение полного цикла
   - Сохранить в дочерние таблицы → получить `Id` → сохранить в `DomainGeneral` с `FK`

### 4. Проверка работоспособности
   - `/domain mooo.com` → данные из кэша или из API → вывод в консоль

## Тесты

Тестовый проект `Threat_detector.Tests` уже создан с пакетами:
- `xUnit`, `Moq`, `Microsoft.NET.Test.Sdk`, `xunit.runner.visualstudio`, `coverlet.collector`
Написание тестов запланировано после стабилизации основной логики доменов.

## Планы по реализации проверки URL

По аналогии с доменами:
- Плоские модели для URL (`ParsedUrlData`)
- HTTP-клиент и парсер для URL-проверки (VirusTotal URL, MetaDefender URL, URLhaus URL)
- Общая таблица `UrlChecks` и дочерние `UrlChecks_VirusTotal`, `UrlChecks_MetaDefender`, `UrlChecks_URLhaus`
- Общий интерфейс `ICheckController<T>` для доменов и URL

## Требования

- .NET 9.0
- SQLite (входит в проект через NuGet пакеты)
- API-ключи для VirusTotal, MetaDefender, URLhaus (бесплатная регистрация на соответствующих сайтах)

## Сборка и запуск

```bash
dotnet build
dotnet run --project "Threat detector.csproj"
```

В консоли вводите:
```
/domain example.com
```