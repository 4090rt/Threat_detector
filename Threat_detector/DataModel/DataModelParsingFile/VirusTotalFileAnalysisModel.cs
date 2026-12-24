using System;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingFile
{
    /// <summary>
    /// Модель для парсинга JSON-ответа VirusTotal при отправке файла на анализ (POST).
    /// Возвращает объект analysis с id и ссылкой self.
    /// </summary>
    public class VirusTotalFileAnalysisResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalFileAnalysisData Data { get; set; } = new();
    }

    public class VirusTotalFileAnalysisData
    {
        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("links")]
        public VirusTotalFileAnalysisLinks Links { get; set; } = new();
    }

    public class VirusTotalFileAnalysisLinks
    {
        [JsonPropertyName("self")]
        public string Self { get; set; } = string.Empty;
    }
}
