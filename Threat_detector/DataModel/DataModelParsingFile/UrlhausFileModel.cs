using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingFile
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа URLhaus по файлу (GET по хешу).
    /// </summary>
    public class UrlhausFileResponse
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("md5_hash")]
        public string Md5Hash { get; set; } = string.Empty;

        [JsonPropertyName("sha256_hash")]
        public string Sha256Hash { get; set; } = string.Empty;

        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("file_size")]
        public string FileSize { get; set; } = string.Empty;

        [JsonPropertyName("signature")]
        public string Signature { get; set; } = string.Empty;

        [JsonPropertyName("firstseen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("lastseen")]
        public string LastSeen { get; set; } = string.Empty;

        [JsonPropertyName("url_count")]
        public string UrlCount { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_download")]
        public string UrlhausDownload { get; set; } = string.Empty;

        [JsonPropertyName("virustotal")]
        public string VirusTotal { get; set; } = string.Empty;

        [JsonPropertyName("imphash")]
        public string Imphash { get; set; } = string.Empty;

        [JsonPropertyName("ssdeep")]
        public string Ssdeep { get; set; } = string.Empty;

        [JsonPropertyName("tlsh")]
        public string Tlsh { get; set; } = string.Empty;

        [JsonPropertyName("magika")]
        public string Magika { get; set; } = string.Empty;

        [JsonPropertyName("urls")]
        public List<FileUrlInfo> Urls { get; set; } = new();
    }

    public class FileUrlInfo
    {
        [JsonPropertyName("url_id")]
        public string UrlId { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("url_status")]
        public string UrlStatus { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("filename")]
        public string Filename { get; set; } = string.Empty;

        [JsonPropertyName("firstseen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("lastseen")]
        public string LastSeen { get; set; } = string.Empty;
    }
}
