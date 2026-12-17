using System;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingURL
{
    /// <summary>
    /// Модель для парсинга JSON-ответа VirusTotal при отправке URL на анализ (POST).
    /// </summary>
    public class VirusTotalUrlAnalysisResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalUrlAnalysisData Data { get; set; } = new();
    }

    public class VirusTotalUrlAnalysisData
    {
        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("links")]
        public VirusTotalUrlAnalysisLinks Links { get; set; } = new();
    }

    public class VirusTotalUrlAnalysisLinks
    {
        [JsonPropertyName("self")]
        public string Self { get; set; } = string.Empty;
    }
}
