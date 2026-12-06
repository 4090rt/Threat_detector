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
    public class ParseVirsutTotalDomain
    {
        private readonly ILogger<ParseVirsutTotalDomain> _logger;
        private readonly static char[] LineSeparators = { '\r', '\n' };

        public ParseVirsutTotalDomain(ILogger<ParseVirsutTotalDomain> logger)
        {
            _logger = logger;
        }

        public async Task<ParsedDomainData> ParseMethod(ReadOnlyMemory<byte> values, CancellationToken cancellationToken)
        {
            try
            {
                if (values.IsEmpty || values.Length == 0)
                {
                    _logger.LogWarning("❌ Получены пустые данные для парсинга");
                    return new ParsedDomainData();
                }

                var options = new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                };

                using JsonDocument jsonDoc = JsonDocument.Parse(values.ToArray());

                var root = jsonDoc.RootElement;

                if (root.TryGetProperty("data", out JsonElement dataElement) && dataElement.TryGetProperty("attributes", out JsonElement attributesElement))
                {
                    var jsonSer = JsonSerializer.Deserialize<DataModelParsingDomain>(values.ToArray(), options);

                    if (jsonSer == null)
                    {
                        _logger.LogWarning("❌ Получены пустые данные при десериализации");
                        return new ParsedDomainData();
                    }

                    ParsedDomainData flatModel = ToFlatModel(jsonSer);
                    return flatModel;
                }
                else
                {
                    _logger.LogError($"❌ Ключевые свойства не найдены в JSON");
                    return new ParsedDomainData();
                }
            }
            catch (JsonException ex)
            {
                _logger.LogError($"❌ Исключение при парсинге JSON: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
        }

        public ParsedDomainData ToFlatModel(DataModelParsingDomain nested)
        {
            if (nested == null || nested.Data == null)
            {
                return new ParsedDomainData();
            }

            var data = nested.Data;
            var attrs = data.Attributes;

            var flat = new ParsedDomainData
            {
                DomainId = data.Id,
                DomainType = data.Type,
                Tld = attrs.Tld,
                Registrar = attrs.Registrar,
                Reputation = attrs.Reputation,
                CreationDate = attrs.CreationDate,
                ExpirationDate = attrs.ExpirationDate,
                LastUpdateDate = attrs.LastUpdateDate,
                LastModificationDate = attrs.LastModificationDate,
                LastAnalysisDate = attrs.LastAnalysisDate,
                FirstSeenDate = attrs.FirstSeenDate,
                WhoisDate = attrs.WhoisDate,
                LastDnsRecordsDate = attrs.LastDnsRecordsDate,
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
                DnsRecords = attrs.LastDnsRecords?.Select(r => $"{r.Type}:{r.Value}").ToList() ?? new List<string>(),
                RdapObjectClassName = attrs.Rdap.ObjectClassName,
                RdapLdhName = attrs.Rdap.LdhName,
                RdapHandle = attrs.Rdap.Handle,
                RdapStatus = attrs.Rdap.Status ?? new List<string>(),
                RdapDelegationSigned = attrs.Rdap.SecureDns.DelegationSigned,
                RdapZoneSigned = attrs.Rdap.SecureDns.ZoneSigned,
                RdapMaxSigLife = attrs.Rdap.SecureDns.MaxSigLife,
                RdapNameservers = attrs.Rdap.Nameservers?.Select(ns => ns.LdhName).ToList() ?? new List<string>()
            };

            // Популярные ранжи — только ранг (timestamp можно опустить для плоской модели)
            if (attrs.PopularityRanks != null)
            {
                foreach (var kvp in attrs.PopularityRanks)
                {
                    flat.PopularityRanks[kvp.Key] = kvp.Value.Rank;
                }
            }
            return flat;
        }
    }
}
