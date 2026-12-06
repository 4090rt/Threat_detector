using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных URLhaus для работы внутри приложения.
    /// Только поля из JSON-ответа, без выдуманных свойств.
    /// При ответе {"query_status": "no_results"} остальные поля остаются пустыми.
    /// </summary>
    public class ParsedUrlhausData
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("host")]
        public string Host { get; set; } = string.Empty;

        [JsonPropertyName("firstseen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("url_count")]
        public string UrlCount { get; set; } = string.Empty;

        [JsonPropertyName("spamhaus_dbl")]
        public string SpamhausDbl { get; set; } = string.Empty;

        [JsonPropertyName("surbl")]
        public string Surbl { get; set; } = string.Empty;

        [JsonPropertyName("urls")]
        public List<string> Urls { get; set; } = new();

        [JsonPropertyName("threats")]
        public List<string> Threats { get; set; } = new();

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();
    }
}
