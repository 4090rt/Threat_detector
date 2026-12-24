## План на завтра

### 1. Получение данных из БД и маппинг в модели - ЕСТЬ
   - Метод SELECT из общей таблицы DomainGeneral по DomainName
   - Получение внешних ключей VirusTotalID, MetaDefenderID, URLHausID из записи
   - Отдельные SELECT в дочерние таблицы (DomainChecks_VirusTotal, DomainChecks_MetaDefender, DomainChecks_URLhaus) по каждому Id
   - Приведение результатов к плоским моделям: ParsedDomainData, ParsedMetaDefenderData, ParsedUrlhausData
   - Создание вспомогательного класса для получения и приведения данных (например, DomainCheckReader или DatabaseReader)

### 1.1 Придумать архитектуро и реализовать 3 уровней таблиц, создание вез уровней заполнение и взаимодействие - ЕСТЬ

### 2. Логика кэша перед HTTP-запросом
   - Перед отправкой HTTP проверять БД: если запись есть и не истекла (TTL 7 дней) — предлагать использовать кэш или запросить свежие данные
   - Если кэша нет — выполнять HTTP-запросы к трём источникам

### 3. Сохранение полного цикла
   - Сохранить в дочерние таблицы → получить Id → сохранить в DomainGeneral с FK

### 4. Проверка работоспособности
   - /domain mooo.com → данные из кэша или из API → вывод в консоль

## Тесты

Тестовый проект Threat_detector.Tests уже создан с пакетами:
- xUnit, Moq, Microsoft.NET.Test.Sdk, xunit.runner.visualstudio, coverlet.collector
Написание тестов запланировано после стабилизации основной логики доменов.

## Планы по реализации проверки URL

По аналогии с доменами:
- Плоские модели для URL (ParsedUrlData)
- HTTP-клиент и парсер для URL-проверки (VirusTotal URL, MetaDefender URL, URLhaus URL)
- Общая таблица UrlChecks и дочерние UrlChecks_VirusTotal, UrlChecks_MetaDefender, UrlChecks_URLhaus
- Общий интерфейс ICheckController<T> для доменов и URL