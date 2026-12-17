using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingDomain;

namespace Threat_detector.Parsers.ParseDomainRequest
{
    public class ParseUrlhausDomain
    {
        private readonly ILogger<ParseUrlhausDomain> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParseUrlhausDomain(ILogger<ParseUrlhausDomain> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedUrlhausData> ParseMethod(ReadOnlyMemory<byte> values, CancellationToken cancellationToken)
        {
            try
            {
                if (values.IsEmpty || values.Length == 0)
                {
                    _logger.LogWarning("❌ Получен пустой ответ от URLhaus");
                    return new ParsedUrlhausData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDoc = JsonDocument.Parse(values.ToArray());

                var root = jsonDoc.RootElement;

                if (root.TryGetProperty("query_status", out JsonElement queryStatusElement))
                {
                    string queryStatus = queryStatusElement.GetString() ?? string.Empty;

                    if (root.TryGetProperty("urlhaus_reference", out JsonElement urlhausReferenceElement)
                        && root.TryGetProperty("host", out JsonElement hostElement))
                    {
                        var jsonser = JsonSerializer.Deserialize<UrlhausDomainResponse>(values.ToArray(), options);

                        if (jsonser == null)
                        {
                            _logger.LogWarning("❌ Получены пустые данные при десериализации");
                            return new ParsedUrlhausData { QueryStatus = queryStatus };
                        }

                        ParsedUrlhausData parsedUrlhausData = ToFlatModel(jsonser);

                        if (string.IsNullOrEmpty(parsedUrlhausData.QueryStatus))
                        {
                            parsedUrlhausData.QueryStatus = queryStatus;
                        }

                        return parsedUrlhausData;
                    }
                    else
                    {
                        _logger.LogWarning($"Нет результатов по URLhaus");
                        return new ParsedUrlhausData { QueryStatus = queryStatus };
                    }
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedUrlhausData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON URLhaus: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning($"⚠️ Задача отменена: {ex.Message}");
                return new ParsedUrlhausData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
            }
        }

        public ParsedUrlhausData ToFlatModel(UrlhausDomainResponse nested)
        {
            if (nested == null)
            {
                return new ParsedUrlhausData();
            }

            var flat = new ParsedUrlhausData
            {
                QueryStatus = nested.QueryStatus,
                UrlhausReference = nested.UrlhausReference,
                Host = nested.Host,
                FirstSeen = nested.FirstSeen,
                UrlCount = nested.UrlCount,
                SpamhausDbl = nested.Blacklists.SpamhausDbl,
                Surbl = nested.Blacklists.Surbl,
                Urls = nested.Urls?.Select(u => u.Url).ToList() ?? new List<string>(),
                Threats = nested.Urls?.Select(u => u.Threat).Where(t => !string.IsNullOrWhiteSpace(t)).ToList() ?? new List<string>(),
                Tags = nested.Urls?.SelectMany(u => u.Tags).Distinct().ToList() ?? new List<string>()
            };

            return flat;
        }
    }
}
