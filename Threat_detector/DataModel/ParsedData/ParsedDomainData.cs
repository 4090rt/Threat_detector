using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская (не вложенная) модель данных домена для работы внутри приложения.
    /// Все поля находятся на одном уровне — без вложенных классов.
    /// </summary>
    public class ParsedDomainData
    {
        // Идентификаторы
        [JsonPropertyName("id")]
        public string DomainId { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string DomainType { get; set; } = string.Empty;

        // Основная информация о домене
        [JsonPropertyName("tld")]
        public string Tld { get; set; } = string.Empty;

        [JsonPropertyName("registrar")]
        public string Registrar { get; set; } = string.Empty;

        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

        // Даты (Unix timestamp)
        [JsonPropertyName("creation_date")]
        public long CreationDate { get; set; }

        [JsonPropertyName("expiration_date")]
        public long ExpirationDate { get; set; }

        [JsonPropertyName("last_update_date")]
        public long LastUpdateDate { get; set; }

        [JsonPropertyName("last_modification_date")]
        public long LastModificationDate { get; set; }

        [JsonPropertyName("last_analysis_date")]
        public long LastAnalysisDate { get; set; }

        [JsonPropertyName("first_seen_date")]
        public long FirstSeenDate { get; set; }

        [JsonPropertyName("whois_date")]
        public long WhoisDate { get; set; }

        [JsonPropertyName("last_dns_records_date")]
        public long LastDnsRecordsDate { get; set; }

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

        // Популярность (ключ — источник, значение — ранг/дата)
        [JsonPropertyName("popularity_ranks")]
        public Dictionary<string, long> PopularityRanks { get; set; } = new();

        // Теги
        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        // DNS-записи (первые несколько значимых, развернуты в строки)
        [JsonPropertyName("last_dns_records")]
        public List<string> DnsRecords { get; set; } = new();

        // RDAP (развернуто на верхний уровень)
        [JsonPropertyName("rdap_object_class_name")]
        public string RdapObjectClassName { get; set; } = string.Empty;

        [JsonPropertyName("rdap_ldh_name")]
        public string RdapLdhName { get; set; } = string.Empty;

        [JsonPropertyName("rdap_handle")]
        public string RdapHandle { get; set; } = string.Empty;

        [JsonPropertyName("rdap_status")]
        public List<string> RdapStatus { get; set; } = new();

        [JsonPropertyName("rdap_secure_dns_delegation_signed")]
        public bool RdapDelegationSigned { get; set; }

        [JsonPropertyName("rdap_secure_dns_zone_signed")]
        public bool RdapZoneSigned { get; set; }

        [JsonPropertyName("rdap_secure_dns_max_sig_life")]
        public long RdapMaxSigLife { get; set; }

        // Имена серверов имён из RDAP
        [JsonPropertyName("rdap_nameservers")]
        public List<string> RdapNameservers { get; set; } = new();

        // Вспомогательные вычисляемые свойства
        public int TotalEngines =>
            MaliciousCount + SuspiciousCount + UndetectedCount + HarmlessCount + TimeoutCount;

        public bool IsMalicious => MaliciousCount > 0;

        public double MaliciousPercentage =>
            TotalEngines > 0 ? Math.Round((double)MaliciousCount / TotalEngines * 100, 2) : 0;
    }
}
