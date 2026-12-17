using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingURL
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа URLhaus по URL (POST).
    /// </summary>
    public class UrlhausUrlResponse
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("url_status")]
        public string UrlStatus { get; set; } = string.Empty;

        [JsonPropertyName("host")]
        public string UrlHost { get; set; } = string.Empty;

        [JsonPropertyName("date_added")]
        public string DateAdded { get; set; } = string.Empty;

        [JsonPropertyName("last_online")]
        public string LastOnline { get; set; } = string.Empty;

        [JsonPropertyName("threat")]
        public string Threat { get; set; } = string.Empty;

        [JsonPropertyName("blacklists")]
        public UrlhausBlacklists Blacklists { get; set; } = new();

        [JsonPropertyName("reporter")]
        public string Reporter { get; set; } = string.Empty;

        [JsonPropertyName("larted")]
        public string Larted { get; set; } = string.Empty;

        [JsonPropertyName("takedown_time_seconds")]
        public string TakedownTimeSeconds { get; set; } = string.Empty;

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("payloads")]
        public List<UrlhausPayloadInfo> Payloads { get; set; } = new();
    }

    public class UrlhausBlacklists
    {
        [JsonPropertyName("spamhaus_dbl")]
        public string SpamhausDbl { get; set; } = string.Empty;

        [JsonPropertyName("surbl")]
        public string Surbl { get; set; } = string.Empty;
    }

    public class UrlhausPayloadInfo
    {
        [JsonPropertyName("firstseen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("filename")]
        public string Filename { get; set; } = string.Empty;

        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("response_size")]
        public string ResponseSize { get; set; } = string.Empty;

        [JsonPropertyName("response_md5")]
        public string ResponseMd5 { get; set; } = string.Empty;

        [JsonPropertyName("response_sha256")]
        public string ResponseSha256 { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_download")]
        public string UrlhausDownload { get; set; } = string.Empty;

        [JsonPropertyName("signature")]
        public string Signature { get; set; } = string.Empty;

        [JsonPropertyName("virustotal")]
        public UrlhausPayloadVirusTotal VirusTotal { get; set; } = new();

        [JsonPropertyName("imphash")]
        public string? Imphash { get; set; }

        [JsonPropertyName("ssdeep")]
        public string? Ssdeep { get; set; }

        [JsonPropertyName("tlsh")]
        public string? Tlsh { get; set; }
    }

    public class UrlhausPayloadVirusTotal
    {
        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;

        [JsonPropertyName("percent")]
        public string Percent { get; set; } = string.Empty;

        [JsonPropertyName("link")]
        public string Link { get; set; } = string.Empty;
    }
}
