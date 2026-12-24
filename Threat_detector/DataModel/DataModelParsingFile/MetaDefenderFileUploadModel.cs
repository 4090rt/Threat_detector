using System;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingFile
{
    /// <summary>
    /// Модель для парсинга JSON-ответа MetaDefender при отправке файла на анализ (POST).
    /// Возвращает data_id, статус и хэши файла.
    /// </summary>
    public class MetaDefenderFileUploadResponse
    {
        [JsonPropertyName("data_id")]
        public string DataId { get; set; } = string.Empty;

        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;

        [JsonPropertyName("in_queue")]
        public int InQueue { get; set; }

        [JsonPropertyName("queue_priority")]
        public string QueuePriority { get; set; } = string.Empty;

        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;
    }
}
