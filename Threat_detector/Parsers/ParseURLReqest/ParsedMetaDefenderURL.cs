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
    public class ParsedMetaDefenderURL
    {
        private readonly ILogger<ParsedMetaDefenderURL> _logger;

        public ParsedMetaDefenderURL(ILogger<ParsedMetaDefenderURL> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedMetaDefenderUrlData> ParsedMethod(ReadOnlyMemory<byte> readOnlyMemory, CancellationToken cancellation)
        {
            try
            {
                if (readOnlyMemory.Length == 0 || readOnlyMemory.IsEmpty)
                    return new ParsedMetaDefenderUrlData();

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                var doc = JsonDocument.Parse(readOnlyMemory.ToArray());
                var root = doc.RootElement;

                if (root.TryGetProperty("address", out JsonElement addressElement) && root.TryGetProperty("lookup_results", out JsonElement lookupElement) &&
                    root.TryGetProperty("whois", out JsonElement whoisElement))
                {
                    var jsonser = JsonSerializer.Deserialize<MetaDefenderUrlResponse>(readOnlyMemory.ToArray(), options);

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации");
                        return new ParsedMetaDefenderUrlData();
                    }

                    ParsedMetaDefenderUrlData parsedMetaDefenderUrlData = ToFlatModel(jsonser);
                    return parsedMetaDefenderUrlData;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedMetaDefenderUrlData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            catch (TaskCanceledException ex) when (!cancellation.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
        }

        public ParsedMetaDefenderUrlData ToFlatModel(MetaDefenderUrlResponse nested)
        {
            if (nested == null)
            {
                return new ParsedMetaDefenderUrlData();
            }

            var lookup = nested.LookupResults;
            var whois = nested.Whois;

            var flat = new ParsedMetaDefenderUrlData
            {
                Address = nested.Address,
                LookupStartTime = lookup?.StartTime,
                DetectedBy = lookup?.DetectedBy ?? 0,
                SourcesCount = lookup?.Sources?.Count ?? 0,
                SourcesSummary = lookup?.Sources?
                    .Select(s => $"{s.Provider}:{s.Assessment}").ToList() ?? new List<string>(),
                WhoisDomainName = whois?.DomainName,
                WhoisRegistrarName = whois?.RegistrarName,
                WhoisCreateDate = whois?.CreateDate,
                WhoisExpireDate = whois?.ExpireDate,
                WhoisNameServers = whois?.NameServers,
                WhoisAuditUpdateDate = whois?.AuditUpdateDate,
                WhoisContactEmail = whois?.ContactEmail,
                WhoisRegCreateDate = whois?.RegCreateDate,
                WhoisRegExpireDate = whois?.RegExpireDate,
                WhoisRegUpdateDate = whois?.RegUpdateDate,
                WhoisRegistrantOrganization = whois?.RegistrantOrganization,
                WhoisRegistrantName = whois?.RegistrantName,
                WhoisRegistrantStreet = whois?.RegistrantStreet,
                WhoisRegistrantCity = whois?.RegistrantCity,
                WhoisRegistrantState = whois?.RegistrantState,
                WhoisRegistrantPostalCode = whois?.RegistrantPostalCode,
                WhoisRegistrantCountry = whois?.RegistrantCountry,
                WhoisRegistrantEmail = whois?.RegistrantEmail,
                WhoisRegistrantPhone = whois?.RegistrantPhone
            };
            return flat;
        }
    }
}
