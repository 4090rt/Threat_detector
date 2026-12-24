using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.DatamModel.ParsedData
{
    /// <summary>
    /// Плоская модель данных URLhaus для файла для работы внутри приложения.
    /// Только поля из JSON-ответа, без выдуманных свойств.
    /// Составлено по реальному JSON-ответу URLhaus (по хешу файла).
    /// При ответе {"query_status": "no_results"} остальные поля остаются пустыми.
    /// </summary>
    public class ParsedUrlhausFileData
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

        // URL из файла (первые несколько)
        [JsonPropertyName("urls")]
        public List<string> Urls { get; set; } = new();

        // Вспомогательные вычисляемые свойства
        public bool IsMalicious => !string.IsNullOrWhiteSpace(Signature) && Signature.ToLower() != "not listed";
    }
}
