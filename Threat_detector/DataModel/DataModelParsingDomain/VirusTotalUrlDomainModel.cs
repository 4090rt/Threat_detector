using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingDomain
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа VirusTotal по URL.
    /// Поддерживает оба варианта ответа: отправка на сканирование и получение результата.
    /// </summary>
    public class VirusTotalUrlDomainResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalUrlData Data { get; set; } = new();
    }

    public class VirusTotalUrlData
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("links")]
        public VirusTotalUrlLinks Links { get; set; } = new();

        [JsonPropertyName("attributes")]
        public VirusTotalUrlAttributes Attributes { get; set; } = new();
    }

    public class VirusTotalUrlLinks
    {
        [JsonPropertyName("self")]
        public string Self { get; set; } = string.Empty;
    }

    public class VirusTotalUrlAttributes
    {
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("last_final_url")]
        public string LastFinalUrl { get; set; } = string.Empty;

        [JsonPropertyName("last_modification_date")]
        public long LastModificationDate { get; set; }

        [JsonPropertyName("last_analysis_date")]
        public long LastAnalysisDate { get; set; }

        [JsonPropertyName("last_submission_date")]
        public long LastSubmissionDate { get; set; }

        [JsonPropertyName("first_submission_date")]
        public long FirstSubmissionDate { get; set; }

        [JsonPropertyName("times_submitted")]
        public int TimesSubmitted { get; set; }

        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

        [JsonPropertyName("categories")]
        public Dictionary<string, string> Categories { get; set; } = new();

        [JsonPropertyName("web_category")]
        public string WebCategory { get; set; } = string.Empty;

        [JsonPropertyName("title")]
        public string Title { get; set; } = string.Empty;

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("threat_names")]
        public List<string> ThreatNames { get; set; } = new();

        [JsonPropertyName("last_analysis_stats")]
        public LastAnalysisStats LastAnalysisStats { get; set; } = new();

        [JsonPropertyName("last_analysis_results")]
        public Dictionary<string, LastAnalysisResult> LastAnalysisResults { get; set; } = new();
    }

    public class LastAnalysisResult
    {
        [JsonPropertyName("engine_name")]
        public string EngineName { get; set; } = string.Empty;

        [JsonPropertyName("category")]
        public string Category { get; set; } = string.Empty;

        [JsonPropertyName("category_name")]
        public string CategoryName { get; set; } = string.Empty;

        [JsonPropertyName("method")]
        public string Method { get; set; } = string.Empty;

        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;
    }
}
