using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных VirusTotal для URL для работы внутри приложения.
    /// Все поля находятся на одном уровне — без вложенных классов.
    /// Составлено по реальному JSON-ответу VirusTotal (GET /api/v3/urls/{id}).
    /// </summary>
    public class ParsedVirusTotalUrlData
    {
        // Идентификаторы
        [JsonPropertyName("id")]
        public string UrlId { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string UrlType { get; set; } = string.Empty;

        // Основная информация о URL
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("last_final_url")]
        public string LastFinalUrl { get; set; } = string.Empty;

        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

        [JsonPropertyName("tld")]
        public string Tld { get; set; } = string.Empty;

        [JsonPropertyName("web_category")]
        public string WebCategory { get; set; } = string.Empty;

        [JsonPropertyName("title")]
        public string Title { get; set; } = string.Empty;

        [JsonPropertyName("user_agent")]
        public string UserAgent { get; set; } = string.Empty;

        [JsonPropertyName("proxy_country")]
        public string ProxyCountry { get; set; } = string.Empty;

        // Даты (Unix timestamp)
        [JsonPropertyName("creation_date")]
        public long CreationDate { get; set; }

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

        // HTTP-ответ
        [JsonPropertyName("last_http_response_code")]
        public int LastHttpResponseCode { get; set; }

        [JsonPropertyName("last_http_response_content_length")]
        public long LastHttpResponseContentLength { get; set; }

        [JsonPropertyName("last_http_response_content_sha256")]
        public string LastHttpResponseContentSha256 { get; set; } = string.Empty;

        // Текстовые поля
        [JsonPropertyName("whois")]
        public string Whois { get; set; } = string.Empty;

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

        // Исходящие ссылки
        [JsonPropertyName("outgoing_links")]
        public List<string> OutgoingLinks { get; set; } = new();

        // Цепочка редиректов
        [JsonPropertyName("redirection_chain")]
        public List<string> RedirectionChain { get; set; } = new();

        // Вспомогательные вычисляемые свойства
        public int TotalEngines =>
            MaliciousCount + SuspiciousCount + UndetectedCount + HarmlessCount + TimeoutCount;

        public bool IsMalicious => MaliciousCount > 0;

        public double MaliciousPercentage =>
            TotalEngines > 0 ? Math.Round((double)MaliciousCount / TotalEngines * 100, 2) : 0;
    }
}
