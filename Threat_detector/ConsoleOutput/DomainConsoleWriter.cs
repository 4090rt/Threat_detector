using System;
using System.Collections.Generic;
using System.Linq;
using Threat_detector.ControllersProgram.StartDomainCheck;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.ConsoleOutput
{
    /// <summary>
    /// Красивый и приятный вывод результатов проверки домена в консоль.
    /// Работает только с плоскими моделями — никакой логики, только отображение.
    /// </summary>
    public class DomainConsoleWriter
    {
        private const string Separator = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
        private const string SectionSep = "──────────────────────────────────────────────────────────────────────";

        public void PrintAllSources(AllDomainSources sources)
        {
            if (sources == null)
            {
                PrintError("Результаты проверки отсутствуют.");
                return;
            }

            PrintHeader();

            PrintVirusTotal(sources._arsedDomainData);
            PrintMetaDefender(sources._arsedMetaDefenderData);
            PrintUrlhaus(sources._arsedUrlhausData);

            PrintFooter();
        }

        public void PrintVirusTotal(ParsedDomainData data)
        {
            if (data == null)
            {
                PrintSection("🦠 VirusTotal", "Нет данных");
                return;
            }

            Console.WriteLine();
            Console.WriteLine($"  🦠 VirusTotal — {data.DomainId}");
            Console.WriteLine(SectionSep);

            PrintField("Тип", data.DomainType);
            PrintField("TLD", data.Tld);
            PrintField("Регистратор", data.Registrar);
            PrintField("Репутация", data.Reputation.ToString(), data.Reputation < 0 ? ConsoleColor.Red : ConsoleColor.Green);
            PrintField("Дата создания", FormatUnixDate(data.CreationDate));
            PrintField("Дата истечения", FormatUnixDate(data.ExpirationDate));
            PrintField("Последний анализ", FormatUnixDate(data.LastAnalysisDate));
            PrintField("Первое обнаружение", FormatUnixDate(data.FirstSeenDate));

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

            if (data.DnsRecords != null && data.DnsRecords.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🌐 DNS-записи:");
                foreach (var dns in data.DnsRecords.Take(5))
                {
                    Console.WriteLine($"    • {dns}");
                }
                if (data.DnsRecords.Count > 5)
                {
                    Console.WriteLine($"    ... и ещё {data.DnsRecords.Count - 5}");
                }
            }

            if (data.RdapStatus != null && data.RdapStatus.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🔒 RDAP статус:");
                foreach (var status in data.RdapStatus)
                {
                    Console.WriteLine($"    • {status}");
                }
            }
        }

        public void PrintMetaDefender(ParsedMetaDefenderData data)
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
            PrintField("Безопасных (benign)", data.BenignCount.ToString(), ConsoleColor.Green);
            PrintField("Регистратор", data.WhoisRegistrarName);
            PrintField("Дата создания", data.WhoisCreateDate);
            PrintField("Дата истечения", data.WhoisExpireDate);
            PrintField("Серверы имён", data.WhoisNameServers);

            if (!string.IsNullOrWhiteSpace(data.WhoisContactEmail))
            {
                PrintField("Контактный email", data.WhoisContactEmail);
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

        public void PrintUrlhaus(ParsedUrlhausData data)
        {
            if (data == null)
            {
                PrintSection("🏠 URLhaus", "Нет данных");
                return;
            }

            Console.WriteLine();
            Console.WriteLine($"  🏠 URLhaus — {data.Host}");
            Console.WriteLine(SectionSep);

            PrintField("Статус запроса", data.QueryStatus, data.QueryStatus.Equals("no_results", StringComparison.OrdinalIgnoreCase) ? ConsoleColor.Yellow : ConsoleColor.Green);
            PrintField("URLhaus ссылка", data.UrlhausReference);
            PrintField("Первое обнаружение", data.FirstSeen);
            PrintField("Количество URL", data.UrlCount);
            PrintField("Spamhaus DBL", data.SpamhausDbl);
            PrintField("SURBL", data.Surbl);

            if (data.Urls != null && data.Urls.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🔗 Найденные URL:");
                foreach (var url in data.Urls.Take(10))
                {
                    Console.WriteLine($"    • {url}");
                }
                if (data.Urls.Count > 10)
                {
                    Console.WriteLine($"    ... и ещё {data.Urls.Count - 10}");
                }
            }

            if (data.Threats != null && data.Threats.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  ⚠️  Угрозы:");
                foreach (var threat in data.Threats)
                {
                    Console.WriteLine($"    • {threat}");
                }
            }

            if (data.Tags != null && data.Tags.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  🏷️  Теги:");
                foreach (var tag in data.Tags)
                {
                    Console.WriteLine($"    • {tag}");
                }
            }
        }

        private void PrintHeader()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(Separator);
            Console.WriteLine("  🔍 ТРЕТИЙ ДЕТЕКТОР — Результаты проверки домена");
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
