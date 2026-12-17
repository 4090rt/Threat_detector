using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Linq;
using System.Text.Json;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingURL;

namespace Threat_detector.Parsers.ParseHostRequest
{
    public class ParsedURLHausURL
    {
        private readonly ILogger<ParsedURLHausURL> _logger;

        public ParsedURLHausURL(ILogger<ParsedURLHausURL> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedUrlhausUrlData> ParsedMethod(ReadOnlyMemory<byte> readOnlyMemory, CancellationToken cancellationToken)
        {
            try
            {
                if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                    return new ParsedUrlhausUrlData();

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                var doc = JsonDocument.Parse(readOnlyMemory.ToArray());
                var root = doc.RootElement;

                if (root.TryGetProperty("query_status", out JsonElement statusElement) && root.TryGetProperty("url_status", out JsonElement listElement) &&
                    root.TryGetProperty("host", out JsonElement hostElement))
                {
                    var jsonser = JsonSerializer.Deserialize<UrlhausUrlResponse>(readOnlyMemory.ToArray(), options);

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации");
                        return new ParsedUrlhausUrlData();
                    }

                    ParsedUrlhausUrlData parsedUrlhausUrlData = ToFlatModel(jsonser);
                    return parsedUrlhausUrlData;
                }
                else if (root.TryGetProperty("query_status", out JsonElement no_resultsElement))
                {
                    return new ParsedUrlhausUrlData();
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedUrlhausUrlData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
        }

        public ParsedUrlhausUrlData ToFlatModel(UrlhausUrlResponse nested)
        {
            if (nested == null)
            {
                return new ParsedUrlhausUrlData();
            }

            var flat = new ParsedUrlhausUrlData
            {
                QueryStatus = nested.QueryStatus,
                Id = nested.Id,
                UrlhausReference = nested.UrlhausReference,
                Url = nested.Url,
                UrlStatus = nested.UrlStatus,
                UrlHost = nested.UrlHost,
                DateAdded = nested.DateAdded,
                LastOnline = nested.LastOnline,
                Threat = nested.Threat,
                SpamhausDbl = nested.Blacklists.SpamhausDbl,
                Surbl = nested.Blacklists.Surbl,
                Reporter = nested.Reporter,
                Larted = nested.Larted,
                TakedownTimeSeconds = nested.TakedownTimeSeconds,
                Tags = nested.Tags ?? new List<string>(),
                PayloadFilenames = nested.Payloads?.Select(p => p.Filename).ToList() ?? new List<string>(),
                PayloadSignatures = nested.Payloads?.Select(p => p.Signature).ToList() ?? new List<string>(),
                PayloadFileTypes = nested.Payloads?.Select(p => p.FileType).ToList() ?? new List<string>(),
                PayloadSha256 = nested.Payloads?.Select(p => p.ResponseSha256).ToList() ?? new List<string>()
            };

            return flat;
        }
    }
}
