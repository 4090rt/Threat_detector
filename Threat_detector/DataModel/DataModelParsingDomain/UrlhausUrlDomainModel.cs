using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingDomain
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа URLhaus по URL.
    /// </summary>
    public class UrlhausUrlDomainResponse
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("threat")]
        public string Threat { get; set; } = string.Empty;

        [JsonPropertyName("blacklists")]
        public List<string> Blacklists { get; set; } = new();

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("first_seen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("last_seen")]
        public string LastSeen { get; set; } = string.Empty;
    }
}
