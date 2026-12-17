using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingURL;

namespace Threat_detector.Parsers.ParseHostRequest
{
    public class ParsedVirusTotalURL
    {
        private readonly ILogger<ParsedVirusTotalURL> _logger;

        public ParsedVirusTotalURL(ILogger<ParsedVirusTotalURL> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedVirusTotalUrlData> ParsedMethod(ReadOnlyMemory<byte> readOnlyMemory, CancellationToken cancellationToken)
        {
            try
            {
                if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                    return new ParsedVirusTotalUrlData();

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                var doc = JsonDocument.Parse(readOnlyMemory.ToArray());
                var root = doc.RootElement;

                if (root.TryGetProperty("data", out JsonElement dataElement) || dataElement.TryGetProperty("id", out JsonElement idElement) &&
                    dataElement.TryGetProperty("links", out JsonElement linksElement))
                {
                    var jsonser = JsonSerializer.Deserialize<VirusTotalUrlResponse>(readOnlyMemory.ToArray(), options);

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации");
                        return new ParsedVirusTotalUrlData();
                    }

                    ParsedVirusTotalUrlData parsedVirusTotalUrlData = ToFlatModel(jsonser);
                    return parsedVirusTotalUrlData;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedVirusTotalUrlData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
        }

        public ParsedVirusTotalUrlData ToFlatModel(VirusTotalUrlResponse nested)
        {
            if (nested == null || nested.Data == null)
            {
                return new ParsedVirusTotalUrlData();
            }

            var data = nested.Data;
            var attrs = data.Attributes;

            var flat = new ParsedVirusTotalUrlData
            {
                UrlId = data.Id,
                UrlType = data.Type,
                Url = attrs.Url,
                LastFinalUrl = attrs.LastFinalUrl,
                Reputation = attrs.Reputation,
                Tld = attrs.Tld,
                WebCategory = attrs.WebCategory,
                Title = attrs.Title,
                UserAgent = attrs.UserAgent,
                ProxyCountry = attrs.ProxyCountry,
                CreationDate = attrs.FirstSubmissionDate,
                FirstSubmissionDate = attrs.FirstSubmissionDate,
                LastSubmissionDate = attrs.LastSubmissionDate,
                LastAnalysisDate = attrs.LastAnalysisDate,
                LastModificationDate = attrs.LastModificationDate,
                TimesSubmitted = attrs.TimesSubmitted,
                LastHttpResponseCode = attrs.LastHttpResponseCode,
                LastHttpResponseContentLength = attrs.LastHttpResponseContentLength,
                LastHttpResponseContentSha256 = attrs.LastHttpResponseContentSha256,
                Whois = attrs.Whois,
                MaliciousCount = attrs.LastAnalysisStats.Malicious,
                SuspiciousCount = attrs.LastAnalysisStats.Suspicious,
                UndetectedCount = attrs.LastAnalysisStats.Undetected,
                HarmlessCount = attrs.LastAnalysisStats.Harmless,
                TimeoutCount = attrs.LastAnalysisStats.Timeout,
                TotalVotesHarmless = attrs.TotalVotes.Harmless,
                TotalVotesMalicious = attrs.TotalVotes.Malicious,
                Categories = attrs.Categories ?? new Dictionary<string, string>(),
                Tags = attrs.Tags ?? new List<string>(),
                ThreatNames = attrs.ThreatNames ?? new List<string>(),
                OutgoingLinks = attrs.OutgoingLinks ?? new List<string>(),
                RedirectionChain = attrs.RedirectionChain ?? new List<string>()
            };

            return flat;
        }
    }
}
