using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingURL
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа MetaDefender по URL (GET).
    /// </summary>
    public class MetaDefenderUrlResponse
    {
        [JsonPropertyName("address")]
        public string Address { get; set; } = string.Empty;

        [JsonPropertyName("lookup_results")]
        public MetaDefenderLookupResults LookupResults { get; set; } = new();

        [JsonPropertyName("whois")]
        public MetaDefenderWhoisInfo Whois { get; set; } = new();
    }

    public class MetaDefenderLookupResults
    {
        [JsonPropertyName("start_time")]
        public string StartTime { get; set; } = string.Empty;

        [JsonPropertyName("detected_by")]
        public int DetectedBy { get; set; }

        [JsonPropertyName("sources")]
        public List<MetaDefenderSourceInfo> Sources { get; set; } = new();
    }

    public class MetaDefenderSourceInfo
    {
        [JsonPropertyName("provider")]
        public string Provider { get; set; } = string.Empty;

        [JsonPropertyName("assessment")]
        public string Assessment { get; set; } = string.Empty;

        [JsonPropertyName("category")]
        public string? Category { get; set; }

        [JsonPropertyName("detect_time")]
        public string DetectTime { get; set; } = string.Empty;

        [JsonPropertyName("update_time")]
        public string UpdateTime { get; set; } = string.Empty;

        [JsonPropertyName("status")]
        public int Status { get; set; }
    }

    public class MetaDefenderWhoisInfo
    {
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("domain_name")]
        public string DomainName { get; set; } = string.Empty;

        [JsonPropertyName("audit_update_date")]
        public string AuditUpdateDate { get; set; } = string.Empty;

        [JsonPropertyName("contact_email")]
        public string ContactEmail { get; set; } = string.Empty;

        [JsonPropertyName("create_date")]
        public string CreateDate { get; set; } = string.Empty;

        [JsonPropertyName("expire_date")]
        public string ExpireDate { get; set; } = string.Empty;

        [JsonPropertyName("name_servers")]
        public string NameServers { get; set; } = string.Empty;

        [JsonPropertyName("registrar_name")]
        public string RegistrarName { get; set; } = string.Empty;

        [JsonPropertyName("reg_create_date")]
        public string RegCreateDate { get; set; } = string.Empty;

        [JsonPropertyName("reg_expire_date")]
        public string RegExpireDate { get; set; } = string.Empty;

        [JsonPropertyName("reg_update_date")]
        public string RegUpdateDate { get; set; } = string.Empty;

        [JsonPropertyName("registrant_organization")]
        public string RegistrantOrganization { get; set; } = string.Empty;

        [JsonPropertyName("registrant_name")]
        public string RegistrantName { get; set; } = string.Empty;

        [JsonPropertyName("registrant_street")]
        public string RegistrantStreet { get; set; } = string.Empty;

        [JsonPropertyName("registrant_city")]
        public string RegistrantCity { get; set; } = string.Empty;

        [JsonPropertyName("registrant_state")]
        public string RegistrantState { get; set; } = string.Empty;

        [JsonPropertyName("registrant_postal_code")]
        public string RegistrantPostalCode { get; set; } = string.Empty;

        [JsonPropertyName("registrant_country")]
        public string RegistrantCountry { get; set; } = string.Empty;

        [JsonPropertyName("registrant_email")]
        public string RegistrantEmail { get; set; } = string.Empty;

        [JsonPropertyName("registrant_phone")]
        public string RegistrantPhone { get; set; } = string.Empty;
    }
}
