using System;
using System.Collections.Generic;
using System.Linq;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ConsoleOutput
{
    /// <summary>
    /// Красивый и приятный вывод результатов проверки URL в консоль.
    /// Работает только с плоскими моделями — никакой логики, только отображение.
    /// </summary>
    public class UrlConsoleWriter
    {
        private const string Separator = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
        private const string SectionSep = "──────────────────────────────────────────────────────────────────────";

        public void PrintAllSources(AllUrlSources sources)
        {
            if (sources == null)
            {
                PrintError("Результаты проверки отсутствуют.");
                return;
            }

            PrintHeader();

            PrintVirusTotal(sources._parsedVirusTotalUrlData);
            PrintMetaDefender(sources._parsedMetaDefenderUrlData);
            PrintUrlhaus(sources._parsedUrlhausUrlData);

            PrintFooter();
        }

        public void PrintVirusTotal(ParsedVirusTotalUrlData data)
        {
            if (data == null)
            {
                PrintSection("🦠 VirusTotal", "Нет данных");
                return;
            }

            Console.WriteLine();
            Console.WriteLine($"  🦠 VirusTotal — {data.Url}");
            Console.WriteLine(SectionSep);

            PrintField("Тип", data.UrlType);
            PrintField("Окончательный URL", data.LastFinalUrl);
            PrintField("Репутация", data.Reputation.ToString(), data.Reputation < 0 ? ConsoleColor.Red : ConsoleColor.Green);
            PrintField("TLD", data.Tld);
            PrintField("Веб-категория", data.WebCategory);
            PrintField("Заголовок", data.Title);
            PrintField("User-Agent", data.UserAgent);
            PrintField("Страна прокси", data.ProxyCountry);
            PrintField("Последний анализ", FormatUnixDate(data.LastAnalysisDate));
            PrintField("Последнее изменение", FormatUnixDate(data.LastModificationDate));
            PrintField("Первая отправка", FormatUnixDate(data.FirstSubmissionDate));
            PrintField("Последняя отправка", FormatUnixDate(data.LastSubmissionDate));
            PrintField("Количество отправок", data.TimesSubmitted.ToString());
            PrintField("HTTP код", data.LastHttpResponseCode.ToString());
            PrintField("Длина контента", data.LastHttpResponseContentLength.ToString());

            Console.WriteLine();
            Console.WriteLine("  📊 Статистика анализа:");
            PrintStatField("  Вредоносных", data.MaliciousCount, data.MaliciousCount > 0 ? ConsoleColor.Red : ConsoleColor.Green);
            PrintStatField("  Подозрительных", data.SuspiciousCount, data.SuspiciousCount > 0 ? ConsoleColor.Yellow : ConsoleColor.Green);
            PrintStatField("  Не обнаружено", data.UndetectedCount, ConsoleColor.Cyan);
            PrintStatField("  Безопасных", data.HarmlessCount, ConsoleColor.Green);
            PrintStatField("  Таймаут", data.TimeoutCount, ConsoleColor.Gray);

            Console.WriteLine();
            Console.WriteLine("  🗳️  Голоса:");
            PrintStatField("    Безопасных", data.TotalVotesHarmless, ConsoleColor.Green);
            PrintStatField("    Вредоносных", data.TotalVotesMalicious, data.TotalVotesMalicious > 0 ? ConsoleColor.Red : ConsoleColor.Green);

            if (!string.IsNullOrWhiteSpace(data.Whois))
            {
                Console.WriteLine();
                Console.WriteLine("  📋 WHOIS (сокращённо):");
                var whoisLines = data.Whois.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Take(5)
                    .Select(l => $"    {l.Trim()}");
                foreach (var line in whoisLines)
                {
                    Console.WriteLine(line);
                }
                if (data.Whois.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Length > 5)
                {
                    Console.WriteLine("    ...");
                }
            }

            if (data.Categories != null && data.Categories.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🏷️  Категории:");
                foreach (var cat in data.Categories)
                {
                    Console.WriteLine($"    • {cat.Key}: {cat.Value}");
                }
            }

            if (data.Tags != null && data.Tags.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🏷️  Теги:");
                foreach (var tag in data.Tags.Take(10))
                {
                    Console.WriteLine($"    • {tag}");
                }
                if (data.Tags.Count > 10)
                {
                    Console.WriteLine($"    ... и ещё {data.Tags.Count - 10}");
                }
            }

            if (data.ThreatNames != null && data.ThreatNames.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  ⚠️  Имена угроз:");
                foreach (var threat in data.ThreatNames.Take(10))
                {
                    Console.WriteLine($"    • {threat}");
                }
            }

            if (data.OutgoingLinks != null && data.OutgoingLinks.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🔗 Исходящие ссылки:");
                foreach (var link in data.OutgoingLinks.Take(5))
                {
                    Console.WriteLine($"    • {link}");
                }
                if (data.OutgoingLinks.Count > 5)
                {
                    Console.WriteLine($"    ... и ещё {data.OutgoingLinks.Count - 5}");
                }
            }

            if (data.RedirectionChain != null && data.RedirectionChain.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🔄 Редиректы:");
                foreach (var redir in data.RedirectionChain.Take(5))
                {
                    Console.WriteLine($"    • {redir}");
                }
            }

            // Вычисляемые свойства
            Console.WriteLine();
            Console.WriteLine("  📈 Итоговые показатели:");
            PrintStatField("    Всего движков", data.TotalEngines, ConsoleColor.Cyan);
            PrintStatField("    Процент вредоносных", (int)data.MaliciousPercentage, data.MaliciousPercentage > 0 ? ConsoleColor.Red : ConsoleColor.Green);
            PrintField("    Является вредоносным", data.IsMalicious ? "Да" : "Нет", data.IsMalicious ? ConsoleColor.Red : ConsoleColor.Green);
        }

        public void PrintMetaDefender(ParsedMetaDefenderUrlData data)
        {
            if (data == null)
            {
                PrintSection("🛡️ MetaDefender", "Нет данных");
                return;
            }

            Console.WriteLine();
            Console.WriteLine($"  🛡️ MetaDefender — {data.Address}");
            Console.WriteLine(SectionSep);

            PrintField("Время проверки", data.LookupStartTime);
            PrintField("Обнаружено источниками", data.DetectedBy.ToString(), data.DetectedBy > 0 ? ConsoleColor.Red : ConsoleColor.Green);
            PrintField("Всего источников", data.SourcesCount.ToString());

            if (!string.IsNullOrWhiteSpace(data.WhoisDomainName))
            {
                PrintField("Домен WHOIS", data.WhoisDomainName);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisRegistrarName))
            {
                PrintField("Регистратор", data.WhoisRegistrarName);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisCreateDate))
            {
                PrintField("Дата создания", data.WhoisCreateDate);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisExpireDate))
            {
                PrintField("Дата истечения", data.WhoisExpireDate);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisNameServers))
            {
                PrintField("Серверы имён", data.WhoisNameServers);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisRegistrantOrganization))
            {
                PrintField("Организация", data.WhoisRegistrantOrganization);
            }
            if (!string.IsNullOrWhiteSpace(data.WhoisRegistrantCountry))
            {
                PrintField("Страна", data.WhoisRegistrantCountry);
            }

            if (data.SourcesSummary != null && data.SourcesSummary.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  📋 Источники:");
                foreach (var source in data.SourcesSummary.Take(10))
                {
                    Console.WriteLine($"    • {source}");
                }
                if (data.SourcesSummary.Count > 10)
                {
                    Console.WriteLine($"    ... и ещё {data.SourcesSummary.Count - 10}");
                }
            }
        }

        public void PrintUrlhaus(ParsedUrlhausUrlData data)
        {
            if (data == null)
            {
                PrintSection("🏠 URLhaus", "Нет данных");
                return;
            }

            Console.WriteLine();
            Console.WriteLine($"  🏠 URLhaus — {data.Url}");
            Console.WriteLine(SectionSep);

            PrintField("Статус запроса", data.QueryStatus, data.QueryStatus.Equals("no_results", StringComparison.OrdinalIgnoreCase) ? ConsoleColor.Yellow : ConsoleColor.Green);
            PrintField("Статус URL", data.UrlStatus);
            PrintField("Угроза", data.Threat, !string.IsNullOrWhiteSpace(data.Threat) && data.Threat.ToLower() != "not listed" ? ConsoleColor.Red : ConsoleColor.Green);
            PrintField("Хост", data.UrlHost);
            PrintField("Дата добавления", data.DateAdded);
            PrintField("Последний раз онлайн", data.LastOnline);
            PrintField("Сpamhaus DBL", data.SpamhausDbl);
            PrintField("SURBL", data.Surbl);
            PrintField("Репортёр", data.Reporter);
            PrintField("LARTED", data.Larted);
            PrintField("Время до удаления (сек.)", data.TakedownTimeSeconds);

            if (data.Tags != null && data.Tags.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🏷️  Теги:");
                foreach (var tag in data.Tags.Take(10))
                {
                    Console.WriteLine($"    • {tag}");
                }
                if (data.Tags.Count > 10)
                {
                    Console.WriteLine($"    ... и ещё {data.Tags.Count - 10}");
                }
            }

            if (data.PayloadFilenames != null && data.PayloadFilenames.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  📦 Полезные нагрузки:");
                for (int i = 0; i < Math.Min(data.PayloadFilenames.Count, 5); i++)
                {
                    Console.WriteLine($"    • {data.PayloadFilenames[i]} (тип: {data.PayloadFileTypes?[i] ?? "?"}, сигнатура: {data.PayloadSignatures?[i] ?? "?"})");
                }
                if (data.PayloadFilenames.Count > 5)
                {
                    Console.WriteLine($"    ... и ещё {data.PayloadFilenames.Count - 5}");
                }
            }
        }

        private void PrintHeader()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(Separator);
            Console.WriteLine("  🔍 ТРЕТИЙ ДЕТЕКТОР — Результаты проверки URL");
            Console.WriteLine($"  Время проверки: {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            Console.WriteLine(Separator);
            Console.ResetColor();
        }

        private void PrintFooter()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(Separator);
            Console.WriteLine("  ✅ Проверка завершена");
            Console.WriteLine(Separator);
            Console.ResetColor();
        }

        private void PrintSection(string title, string status)
        {
            Console.WriteLine();
            Console.WriteLine($"  {title} — {status}");
            Console.WriteLine(SectionSep);
        }

        private void PrintField(string label, string value, ConsoleColor? color = null)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                value = "—";
            }

            Console.ForegroundColor = ConsoleColor.Gray;
            Console.Write($"    {label}: ");
            if (color.HasValue)
            {
                Console.ForegroundColor = color.Value;
            }
            Console.WriteLine(value);
            Console.ResetColor();
        }

        private void PrintStatField(string label, int count, ConsoleColor color)
        {
            Console.ForegroundColor = ConsoleColor.Gray;
            Console.Write($"    {label}: ");
            Console.ForegroundColor = color;
            Console.WriteLine(count);
            Console.ResetColor();
        }

        private static string FormatUnixDate(long unixTimestamp)
        {
            try
            {
                var dateTime = DateTimeOffset.FromUnixTimeSeconds(unixTimestamp).DateTime;
                return dateTime.ToString("yyyy-MM-dd HH:mm:ss");
            }
            catch
            {
                return "—";
            }
        }

        private static void PrintError(string message)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"  ❌ {message}");
            Console.ResetColor();
        }
    }
}
