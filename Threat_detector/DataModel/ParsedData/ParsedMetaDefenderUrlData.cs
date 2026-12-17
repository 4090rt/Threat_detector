using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных MetaDefender для URL для работы внутри приложения.
    /// Только поля из JSON-ответа, без выдуманных свойств.
    /// Структура одинакова для любого результата запроса.
    /// Составлено по реальному JSON-ответу MetaDefender (GET /v4/domain/{address}).
    /// </summary>
    public class ParsedMetaDefenderUrlData
    {
        [JsonPropertyName("address")]
        public string Address { get; set; } = string.Empty;

        [JsonPropertyName("lookup_start_time")]
        public string LookupStartTime { get; set; } = string.Empty;

        [JsonPropertyName("detected_by")]
        public int DetectedBy { get; set; }

        [JsonPropertyName("sources_count")]
        public int SourcesCount { get; set; }

        [JsonPropertyName("sources_summary")]
        public List<string> SourcesSummary { get; set; } = new();

        [JsonPropertyName("whois_domain_name")]
        public string WhoisDomainName { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrar_name")]
        public string WhoisRegistrarName { get; set; } = string.Empty;

        [JsonPropertyName("whois_create_date")]
        public string WhoisCreateDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_expire_date")]
        public string WhoisExpireDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_name_servers")]
        public string WhoisNameServers { get; set; } = string.Empty;

        [JsonPropertyName("whois_audit_update_date")]
        public string WhoisAuditUpdateDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_contact_email")]
        public string WhoisContactEmail { get; set; } = string.Empty;

        [JsonPropertyName("whois_reg_create_date")]
        public string WhoisRegCreateDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_reg_expire_date")]
        public string WhoisRegExpireDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_reg_update_date")]
        public string WhoisRegUpdateDate { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_organization")]
        public string WhoisRegistrantOrganization { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_name")]
        public string WhoisRegistrantName { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_street")]
        public string WhoisRegistrantStreet { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_city")]
        public string WhoisRegistrantCity { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_state")]
        public string WhoisRegistrantState { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_postal_code")]
        public string WhoisRegistrantPostalCode { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_country")]
        public string WhoisRegistrantCountry { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_email")]
        public string WhoisRegistrantEmail { get; set; } = string.Empty;

        [JsonPropertyName("whois_registrant_phone")]
        public string WhoisRegistrantPhone { get; set; } = string.Empty;
    }
}
