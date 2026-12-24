using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingFile
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа VirusTotal по файлу (GET /api/v3/files/{id} или /analyses/{id}).
    /// </summary>
    public class VirusTotalFileResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalFileData Data { get; set; } = new();
    }

    public class VirusTotalFileData
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("links")]
        public VirusTotalFileLinks Links { get; set; } = new();

        [JsonPropertyName("attributes")]
        public VirusTotalFileAttributes Attributes { get; set; } = new();
    }

    public class VirusTotalFileLinks
    {
        [JsonPropertyName("self")]
        public string Self { get; set; } = string.Empty;
    }

    public class VirusTotalFileAttributes
    {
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

        [JsonPropertyName("reputation")]
        public int Reputation { get; set; }

        [JsonPropertyName("last_analysis_date")]
        public long LastAnalysisDate { get; set; }

        [JsonPropertyName("last_modification_date")]
        public long LastModificationDate { get; set; }

        [JsonPropertyName("first_submission_date")]
        public long FirstSubmissionDate { get; set; }

        [JsonPropertyName("last_submission_date")]
        public long LastSubmissionDate { get; set; }

        [JsonPropertyName("times_submitted")]
        public int TimesSubmitted { get; set; }

        [JsonPropertyName("file_size")]
        public long FileSize { get; set; }

        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("file_type_description")]
        public string FileTypeDescription { get; set; } = string.Empty;

        [JsonPropertyName("magic")]
        public string Magic { get; set; } = string.Empty;

        [JsonPropertyName("trid")]
        public List<TridFileType> Trid { get; set; } = new();

        [JsonPropertyName("categories")]
        public Dictionary<string, string> Categories { get; set; } = new();

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("threat_names")]
        public List<string> ThreatNames { get; set; } = new();

        [JsonPropertyName("last_analysis_stats")]
        public LastAnalysisStats LastAnalysisStats { get; set; } = new();

        [JsonPropertyName("last_analysis_results")]
        public Dictionary<string, LastAnalysisResult> LastAnalysisResults { get; set; } = new();

        [JsonPropertyName("total_votes")]
        public TotalVotes TotalVotes { get; set; } = new();
    }

    public class TridFileType
    {
        [JsonPropertyName("file_type")]
        public string FileType { get; set; } = string.Empty;

        [JsonPropertyName("probability")]
        public int Probability { get; set; }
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

    public class LastAnalysisResult
    {
        [JsonPropertyName("engine_name")]
        public string EngineName { get; set; } = string.Empty;

        [JsonPropertyName("category")]
        public string Category { get; set; } = string.Empty;

        [JsonPropertyName("category_name")]
        public string CategoryName { get; set; } = string.Empty;

        [JsonPropertyName("method")]
        public string Method { get; set; } = string.Empty;

        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;
    }

    public class TotalVotes
    {
        [JsonPropertyName("harmless")]
        public int Harmless { get; set; }

        [JsonPropertyName("malicious")]
        public int Malicious { get; set; }
    }
}
