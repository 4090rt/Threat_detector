using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingDomain
{
    /// <summary>
    /// Модель данных для парсинга ответа VirusTotal по домену.
    /// Содержит только основные и полезные поля.
    /// </summary>
    public class DataModelParsingDomain
    {
        [JsonPropertyName("data")]
        public DomainData Data { get; set; } = new();
    }

    public class DomainData
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("attributes")]
        public DomainAttributes Attributes { get; set; } = new();
    }

    public class DomainAttributes
    {
        [JsonPropertyName("tld")]
        public string Tld { get; set; } = string.Empty;

        [JsonPropertyName("registrar")]
        public string Registrar { get; set; } = string.Empty;

        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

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

        [JsonPropertyName("whois")]
        public string Whois { get; set; } = string.Empty;

        [JsonPropertyName("last_dns_records")]
        public List<DnsRecord> LastDnsRecords { get; set; } = new();

        [JsonPropertyName("last_analysis_stats")]
        public LastAnalysisStats LastAnalysisStats { get; set; } = new();

        [JsonPropertyName("total_votes")]
        public TotalVotes TotalVotes { get; set; } = new();

        [JsonPropertyName("categories")]
        public Dictionary<string, string> Categories { get; set; } = new();

        [JsonPropertyName("popularity_ranks")]
        public Dictionary<string, PopularityRank> PopularityRanks { get; set; } = new();

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("rdap")]
        public RdapInfo Rdap { get; set; } = new();
    }

    public class DnsRecord
    {
        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("ttl")]
        public long Ttl { get; set; }

        [JsonPropertyName("value")]
        public string Value { get; set; } = string.Empty;

        [JsonPropertyName("priority")]
        public long? Priority { get; set; }
    }

    public class LastAnalysisStats
    {
        [JsonPropertyName("malicious")]
        public int Malicious { get; set; }

        [JsonPropertyName("suspicious")]
        public int Suspicious { get; set; }

        [JsonPropertyName("undetected")]
        public int Undetected { get; set; }

        [JsonPropertyName("harmless")]
        public int Harmless { get; set; }

        [JsonPropertyName("timeout")]
        public int Timeout { get; set; }
    }

    public class TotalVotes
    {
        [JsonPropertyName("harmless")]
        public int Harmless { get; set; }

        [JsonPropertyName("malicious")]
        public int Malicious { get; set; }
    }

    public class PopularityRank
    {
        [JsonPropertyName("rank")]
        public long Rank { get; set; }

        [JsonPropertyName("timestamp")]
        public long Timestamp { get; set; }
    }

    public class RdapInfo
    {
        [JsonPropertyName("object_class_name")]
        public string ObjectClassName { get; set; } = string.Empty;

        [JsonPropertyName("ldh_name")]
        public string LdhName { get; set; } = string.Empty;

        [JsonPropertyName("handle")]
        public string Handle { get; set; } = string.Empty;

        [JsonPropertyName("status")]
        public List<string> Status { get; set; } = new();

        [JsonPropertyName("secure_dns")]
        public SecureDns SecureDns { get; set; } = new();

        [JsonPropertyName("nameservers")]
        public List<RdapNameserver> Nameservers { get; set; } = new();

        [JsonPropertyName("entities")]
        public List<RdapEntity> Entities { get; set; } = new();
    }

    public class SecureDns
    {
        [JsonPropertyName("delegation_signed")]
        public bool DelegationSigned { get; set; }

        [JsonPropertyName("zone_signed")]
        public bool ZoneSigned { get; set; }

        [JsonPropertyName("max_sig_life")]
        public long MaxSigLife { get; set; }
    }

    public class RdapNameserver
    {
        [JsonPropertyName("ldh_name")]
        public string LdhName { get; set; } = string.Empty;

        [JsonPropertyName("object_class_name")]
        public string ObjectClassName { get; set; } = string.Empty;

        [JsonPropertyName("status")]
        public List<string> Status { get; set; } = new();
    }

    public class RdapEntity
    {
        [JsonPropertyName("object_class_name")]
        public string ObjectClassName { get; set; } = string.Empty;

        [JsonPropertyName("handle")]
        public string Handle { get; set; } = string.Empty;

        [JsonPropertyName("roles")]
        public List<string> Roles { get; set; } = new();

        [JsonPropertyName("vcard_array")]
        public List<object> VcardArray { get; set; } = new();
    }
}
