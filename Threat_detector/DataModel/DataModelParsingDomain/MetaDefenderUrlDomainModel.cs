using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingDomain
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа MetaDefender по URL.
    /// Структура повторяет ответ API: корень -> address, lookup_results, whois.
    /// </summary>
    public class MetaDefenderUrlDomainResponse
    {
        [JsonPropertyName("address")]
        public string Address { get; set; } = string.Empty;

        [JsonPropertyName("lookup_results")]
        public LookupResults LookupResults { get; set; } = new();

        [JsonPropertyName("whois")]
        public WhoisInfo Whois { get; set; } = new();
    }
}
