using System;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных MetaDefender для ответа при отправке файла на анализ (POST).
    /// Содержит data_id, статус и хэши файла.
    /// </summary>
    public class ParsedMetaDefenderFileUploadData
    {
        // Идентификатор данных файла в MetaDefender
        [JsonPropertyName("data_id")]
        public string DataId { get; set; } = string.Empty;

        // Статус очереди (например, "in_queue", "completed", "error")
        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;

        // Находится ли файл в очереди на сканирование
        [JsonPropertyName("in_queue")]
        public bool InQueue { get; set; }

        // Приоритет очереди
        [JsonPropertyName("queue_priority")]
        public int QueuePriority { get; set; }

        // SHA-1 хэш файла
        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        // SHA-256 хэш файла
        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        // Вспомогательное свойство: показывает, что файл принят и находится в очереди
        public bool IsQueued => InQueue || Status.Equals("in_queue", StringComparison.OrdinalIgnoreCase);

        // Показывает, что сканирование завершено
        public bool IsCompleted => Status.Equals("completed", StringComparison.OrdinalIgnoreCase);
    }
}
