using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных VirusTotal для файла для работы внутри приложения.
    /// Все поля находятся на одном уровне — без вложенных классов.
    /// Составлено по реальному JSON-ответу VirusTotal (GET /api/v3/files/{hash}).
    /// </summary>
    public class ParsedVirusTotalFileData
    {
        // Идентификаторы
        [JsonPropertyName("id")]
        public string FileId { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string FileTypeName { get; set; } = string.Empty;

        // Хэши файла
        [JsonPropertyName("md5")]
        public string Md5 { get; set; } = string.Empty;

        [JsonPropertyName("sha1")]
        public string Sha1 { get; set; } = string.Empty;

        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        [JsonPropertyName("ssdeep")]
        public string Ssdeep { get; set; } = string.Empty;

        [JsonPropertyName("tlsh")]
        public string Tlsh { get; set; } = string.Empty;

        // Основная информация о файле
        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

        [JsonPropertyName("file_size")]
        public long FileSize { get; set; }

        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("file_type_description")]
        public string FileTypeDescription { get; set; } = string.Empty;

        [JsonPropertyName("magic")]
        public string Magic { get; set; } = string.Empty;

        // Даты (Unix timestamp)
        [JsonPropertyName("first_submission_date")]
        public long FirstSubmissionDate { get; set; }

        [JsonPropertyName("last_submission_date")]
        public long LastSubmissionDate { get; set; }

        [JsonPropertyName("last_analysis_date")]
        public long LastAnalysisDate { get; set; }

        [JsonPropertyName("last_modification_date")]
        public long LastModificationDate { get; set; }

        [JsonPropertyName("times_submitted")]
        public int TimesSubmitted { get; set; }

        // Статистика последнего анализа (развернута на верхний уровень)
        [JsonPropertyName("last_analysis_stats_malicious")]
        public int MaliciousCount { get; set; }

        [JsonPropertyName("last_analysis_stats_suspicious")]
        public int SuspiciousCount { get; set; }

        [JsonPropertyName("last_analysis_stats_undetected")]
        public int UndetectedCount { get; set; }

        [JsonPropertyName("last_analysis_stats_harmless")]
        public int HarmlessCount { get; set; }

        [JsonPropertyName("last_analysis_stats_timeout")]
        public int TimeoutCount { get; set; }

        // Голоса (развернуты на верхний уровень)
        [JsonPropertyName("total_votes_harmless")]
        public int TotalVotesHarmless { get; set; }

        [JsonPropertyName("total_votes_malicious")]
        public int TotalVotesMalicious { get; set; }

        // Категории от разных движков (ключ — движок, значение — категория)
        [JsonPropertyName("categories")]
        public Dictionary<string, string> Categories { get; set; } = new();

        // Теги
        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        // Имена угроз
        [JsonPropertyName("threat_names")]
        public List<string> ThreatNames { get; set; } = new();

        // Вспомогательные вычисляемые свойства
        public int TotalEngines =>
            MaliciousCount + SuspiciousCount + UndetectedCount + HarmlessCount + TimeoutCount;

        public bool IsMalicious => MaliciousCount > 0;

        public double MaliciousPercentage =>
            TotalEngines > 0 ? Math.Round((double)MaliciousCount / TotalEngines * 100, 2) : 0;
    }
}
