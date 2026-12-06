using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingDomain;

namespace Threat_detector.Parsers.ParseDomainRequest
{
    public class ParseMetaDefenderDomain
    {
        private readonly ILogger<ParseVirsutTotalDomain> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParseMetaDefenderDomain(ILogger<ParseVirsutTotalDomain> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedMetaDefenderData> ParseMethod(ReadOnlyMemory<byte> response, CancellationToken cancellationToken)
        {
            try
            { 
                if (response.IsEmpty || response.Length == 0)
                {
                    _logger.LogWarning("❌ Получен пустой ответ от MetaDefender");
                    return new ParsedMetaDefenderData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDocument = JsonDocument.Parse(response.ToArray());
                var root = jsonDocument.RootElement;

                if (root.TryGetProperty("address", out JsonElement addressElement) && addressElement.TryGetProperty("lookup_results", out JsonElement lookupResultsElement)
                && addressElement.TryGetProperty("whois", out JsonElement whoisElement))
                {
                    var jsonser = JsonSerializer.Deserialize<MetaDefenderDomainResponse>(response.ToArray(), options);

                    if (jsonser == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации");
                        return new ParsedMetaDefenderData();
                    }

                    ParsedMetaDefenderData parsedMetaDefenderData = ToFlatModel(jsonser);
                    return parsedMetaDefenderData;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedMetaDefenderData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
        }

        public ParsedMetaDefenderData ToFlatModel(MetaDefenderDomainResponse nested)
        {
            if (nested == null)
            {
                return new ParsedMetaDefenderData();
            }

            var lookup = nested.LookupResults;
            var whois = nested.Whois;

            var flat = new ParsedMetaDefenderData
            {
                Address = nested.Address,
                LookupStartTime = lookup.StartTime,
                DetectedBy = lookup.DetectedBy,
                SourcesCount = lookup.Sources?.Count ?? 0,
                BenignCount = lookup.Sources?
                    .Count(s => s.Assessment.Equals("benign", StringComparison.OrdinalIgnoreCase)) ?? 0,
                SourcesSummary = lookup.Sources?
                    .Select(s => $"{s.Provider}:{s.Assessment}").ToList() ?? new List<string>(),
                WhoisDomainName = whois.DomainName,
                WhoisRegistrarName = whois.RegistrarName,
                WhoisCreateDate = whois.CreateDate,
                WhoisExpireDate = whois.ExpireDate,
                WhoisNameServers = whois.NameServers,
                WhoisAuditUpdateDate = whois.AuditUpdateDate,
                WhoisContactEmail = whois.ContactEmail,
                WhoisRegCreateDate = whois.RegCreateDate,
                WhoisRegExpireDate = whois.RegExpireDate,
                WhoisRegUpdateDate = whois.RegUpdateDate,
                WhoisRegistrantOrganization = whois.RegistrantOrganization,
                WhoisRegistrantName = whois.RegistrantName,
                WhoisRegistrantStreet = whois.RegistrantStreet,
                WhoisRegistrantCity = whois.RegistrantCity,
                WhoisRegistrantState = whois.RegistrantState,
                WhoisRegistrantPostalCode = whois.RegistrantPostalCode,
                WhoisRegistrantCountry = whois.RegistrantCountry,
                WhoisRegistrantEmail = whois.RegistrantEmail,
                WhoisRegistrantPhone = whois.RegistrantPhone
            };

            return flat;
        }
    }
}

