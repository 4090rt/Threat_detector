using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingURL
{
    /// <summary>
    /// Вложенная модель для парсинга JSON-ответа VirusTotal по URL (GET).
    /// </summary>
    public class VirusTotalUrlResponse
    {
        [JsonPropertyName("data")]
        public VirusTotalUrlData Data { get; set; } = new();
    }

    public class VirusTotalUrlData
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("links")]
        public VirusTotalUrlLinks Links { get; set; } = new();

        [JsonPropertyName("attributes")]
        public VirusTotalUrlAttributes Attributes { get; set; } = new();
    }

    public class VirusTotalUrlLinks
    {
        [JsonPropertyName("self")]
        public string Self { get; set; } = string.Empty;
    }

    public class VirusTotalUrlAttributes
    {
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("last_final_url")]
        public string LastFinalUrl { get; set; } = string.Empty;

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

        [JsonPropertyName("last_http_response_code")]
        public int LastHttpResponseCode { get; set; }

        [JsonPropertyName("last_http_response_content_length")]
        public long LastHttpResponseContentLength { get; set; }

        [JsonPropertyName("last_http_response_content_sha256")]
        public string LastHttpResponseContentSha256 { get; set; } = string.Empty;

        [JsonPropertyName("categories")]
        public Dictionary<string, string> Categories { get; set; } = new();

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("threat_names")]
        public List<string> ThreatNames { get; set; } = new();

        [JsonPropertyName("last_analysis_stats")]
        public VirusTotalUrlLastAnalysisStats LastAnalysisStats { get; set; } = new();

        [JsonPropertyName("last_analysis_results")]
        public Dictionary<string, VirusTotalUrlLastAnalysisResult> LastAnalysisResults { get; set; } = new();

        [JsonPropertyName("total_votes")]
        public VirusTotalUrlTotalVotes TotalVotes { get; set; } = new();

        [JsonPropertyName("whois")]
        public string Whois { get; set; } = string.Empty;

        [JsonPropertyName("outgoing_links")]
        public List<string> OutgoingLinks { get; set; } = new();

        [JsonPropertyName("redirection_chain")]
        public List<string> RedirectionChain { get; set; } = new();
    }

    public class VirusTotalUrlLastAnalysisStats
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

    public class VirusTotalUrlLastAnalysisResult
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

    public class VirusTotalUrlTotalVotes
    {
        [JsonPropertyName("harmless")]
        public int Harmless { get; set; }

        [JsonPropertyName("malicious")]
        public int Malicious { get; set; }
    }
}
