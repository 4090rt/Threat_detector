using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Threat_detector.Models.ParsingDomain
{

    public class UrlhausDomainResponse
    {
        [JsonPropertyName("query_status")]
        public string QueryStatus { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("host")]
        public string Host { get; set; } = string.Empty;

        [JsonPropertyName("firstseen")]
        public string FirstSeen { get; set; } = string.Empty;

        [JsonPropertyName("url_count")]
        public string UrlCount { get; set; } = string.Empty;

        [JsonPropertyName("blacklists")]
        public Blacklists Blacklists { get; set; } = new();

        [JsonPropertyName("urls")]
        public List<UrlInfo> Urls { get; set; } = new();
    }

    public class Blacklists
    {
        [JsonPropertyName("spamhaus_dbl")]
        public string SpamhausDbl { get; set; } = string.Empty;

        [JsonPropertyName("surbl")]
        public string Surbl { get; set; } = string.Empty;
    }

    public class UrlInfo
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("urlhaus_reference")]
        public string UrlhausReference { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("url_status")]
        public string UrlStatus { get; set; } = string.Empty;

        [JsonPropertyName("date_added")]
        public string DateAdded { get; set; } = string.Empty;

        [JsonPropertyName("threat")]
        public string Threat { get; set; } = string.Empty;

        [JsonPropertyName("reporter")]
        public string Reporter { get; set; } = string.Empty;

        [JsonPropertyName("larted")]
        public string Larted { get; set; } = string.Empty;

        [JsonPropertyName("takedown_time_seconds")]
        public long? TakedownTimeSeconds { get; set; }

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();
    }
}
