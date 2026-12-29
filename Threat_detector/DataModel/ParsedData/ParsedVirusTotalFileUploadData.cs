using System;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных VirusTotal для ответа при отправке файла на анализ (POST).
    /// Содержит идентификатор анализа, который затем используется для получения результата через GET.
    /// </summary>
    public class ParsedVirusTotalFileUploadData
    {
        // Идентификатор анализа, возвращаемый после отправки файла
        [JsonPropertyName("id")]
        public string AnalysisId { get; set; } = string.Empty;

        // Тип объекта (всегда "analysis")
        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        // Ссылка для получения результата анализа
        [JsonPropertyName("self")]
        public string SelfLink { get; set; } = string.Empty;

        // Вспомогательное свойство: извлечён ID анализа из ссылки self, если сам id пуст
        public string ExtractedAnalysisId =>
            !string.IsNullOrEmpty(AnalysisId) ? AnalysisId : ExtractIdFromSelfLink(SelfLink);

        private static string ExtractIdFromSelfLink(string selfLink)
        {
            if (string.IsNullOrWhiteSpace(selfLink))
                return string.Empty;

            try
            {
                var uri = new Uri(selfLink);
                var segments = uri.Segments;
                return segments.Length > 0 ? segments[segments.Length - 1] : string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }

        // Показывает, был ли получен валидный ID анализа
        public bool HasAnalysisId => !string.IsNullOrWhiteSpace(AnalysisId) || !string.IsNullOrWhiteSpace(ExtractedAnalysisId);
    }
}
