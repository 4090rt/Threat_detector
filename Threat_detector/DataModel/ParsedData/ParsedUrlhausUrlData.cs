using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных URLhaus для URL для работы внутри приложения.
    /// Только поля из JSON-ответа, без выдуманных свойств.
    /// Составлено по реальному JSON-ответу URLhaus (POST /v1/url/).
    /// При ответе {"query_status": "no_results"} остальные поля остаются пустыми.
    /// </summary>
    public class ParsedUrlhausUrlData
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("url_status")]
        public string UrlStatus { get; set; } = string.Empty;

        [JsonPropertyName("host")]
        public string UrlHost { get; set; } = string.Empty;

        [JsonPropertyName("date_added")]
        public string DateAdded { get; set; } = string.Empty;

        [JsonPropertyName("last_online")]
        public string LastOnline { get; set; } = string.Empty;

        [JsonPropertyName("threat")]
        public string Threat { get; set; } = string.Empty;

        [JsonPropertyName("spamhaus_dbl")]
        public string SpamhausDbl { get; set; } = string.Empty;

        [JsonPropertyName("surbl")]
        public string Surbl { get; set; } = string.Empty;

        [JsonPropertyName("reporter")]
        public string Reporter { get; set; } = string.Empty;

        [JsonPropertyName("larted")]
        public string Larted { get; set; } = string.Empty;

        [JsonPropertyName("takedown_time_seconds")]
        public string TakedownTimeSeconds { get; set; } = string.Empty;

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        // Полезные нагрузки (имена файлов и сигнатуры)
        [JsonPropertyName("payload_filenames")]
        public List<string> PayloadFilenames { get; set; } = new();

        [JsonPropertyName("payload_signatures")]
        public List<string> PayloadSignatures { get; set; } = new();

        [JsonPropertyName("payload_file_types")]
        public List<string> PayloadFileTypes { get; set; } = new();

        [JsonPropertyName("payload_sha256")]
        public List<string> PayloadSha256 { get; set; } = new();
    }
}
