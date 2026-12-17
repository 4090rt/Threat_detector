using Moq;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.Parsers.ParseHostRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersURL
{
    public class ParserVirustTotalURLTest
    {
        [Fact]
        public async Task TestedVirusTotalURL()
        {
            var moqLogger = new Mock<Microsoft.Extensions.Logging.ILogger<ParsedVirusTotalURL>>();

            var jsonVirusTotal = """
{
    "data": {
        "id": "u-192a5684d27f2cf5cb9e16e05cb5d91d6d03c1882f2ab5035d587f8245021528-1e080b4b",
        "type": "url",
        "links": {
            "self": "https://www.virustotal.com/api/v3/urls/192a5684d27f2cf5cb9e16e05cb5d91d6d03c1882f2ab5035d587f8245021528"
        },
        "attributes": {
            "url": "https://example.com/page",
            "last_final_url": "https://example.com/page/",
            "reputation": 0,
            "tld": "com",
            "web_category": "technology",
            "title": "Example Domain",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "proxy_country": "US",
            "last_http_response_code": 200,
            "last_http_response_content_length": 1234,
            "last_http_response_content_sha256": "a3fe19a26c5657511b434183ffd1c2b228776f84d0cc1b4f9b81f9b4ff284f4e",
            "whois": "example.com",
            "creation_date": 1720328264,
            "first_submission_date": 1720328264,
            "last_submission_date": 1797427367,
            "times_submitted": 5,
            "last_analysis_date": 1797427367,
            "last_modification_date": 1797441013,
            "categories": {
                "Google": "technology",
                "AlphaSOC": "search engines & portals"
            },
            "tags": ["trackers", "external-resources"],
            "threat_names": [],
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 34,
                "harmless": 59,
                "timeout": 0
            },
            "total_votes": {
                "harmless": 0,
                "malicious": 0
            },
            "last_analysis_results": {
                "Google Safe Browsing": {
                    "engine_name": "Google Safe Browsing",
                    "category": "harmless",
                    "category_name": "harmless",
                    "method": "blacklist",
                    "result": "clean"
                }
            },
            "outgoing_links": ["https://example.com/other"],
            "redirection_chain": ["https://example.com/page", "https://example.com/page/"]
        }
    }
}
""";

            ReadOnlyMemory<byte> jsonbytes = Encoding.UTF8.GetBytes(jsonVirusTotal);

            var parser = new ParsedVirusTotalURL(moqLogger.Object);

            var result = await parser.ParsedMethod(jsonbytes, CancellationToken.None);

            // Основные поля
            Assert.Equal("u-192a5684d27f2cf5cb9e16e05cb5d91d6d03c1882f2ab5035d587f8245021528-1e080b4b", result.UrlId);
            Assert.Equal("url", result.UrlType);
            Assert.Equal("https://example.com/page", result.Url);
            Assert.Equal("https://example.com/page/", result.LastFinalUrl);
            Assert.Equal(0, result.Reputation);
            Assert.Equal("com", result.Tld);
            Assert.Equal("technology", result.WebCategory);
            Assert.Equal("Example Domain", result.Title);
            Assert.Equal("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", result.UserAgent);
            Assert.Equal("US", result.ProxyCountry);

            // Даты
            Assert.Equal(1720328264L, result.CreationDate);
            Assert.Equal(1720328264L, result.FirstSubmissionDate);
            Assert.Equal(1797427367L, result.LastSubmissionDate);
            Assert.Equal(5, result.TimesSubmitted);
            Assert.Equal(1797427367L, result.LastAnalysisDate);
            Assert.Equal(1797441013L, result.LastModificationDate);

            // HTTP-ответ
            Assert.Equal(200, result.LastHttpResponseCode);
            Assert.Equal(1234L, result.LastHttpResponseContentLength);
            Assert.Equal("a3fe19a26c5657511b434183ffd1c2b228776f84d0cc1b4f9b81f9b4ff284f4e", result.LastHttpResponseContentSha256);

            // Текстовые поля
            Assert.Equal("example.com", result.Whois);

            // Статистика анализа
            Assert.Equal(0, result.MaliciousCount);
            Assert.Equal(0, result.SuspiciousCount);
            Assert.Equal(34, result.UndetectedCount);
            Assert.Equal(59, result.HarmlessCount);
            Assert.Equal(0, result.TimeoutCount);

            // Голоса
            Assert.Equal(0, result.TotalVotesHarmless);
            Assert.Equal(0, result.TotalVotesMalicious);

            // Категории
            Assert.Equal(2, result.Categories.Count);
            Assert.Equal("technology", result.Categories["Google"]);
            Assert.Equal("search engines & portals", result.Categories["AlphaSOC"]);

            // Теги
            Assert.Equal(2, result.Tags.Count);
            Assert.Equal("trackers", result.Tags[0]);
            Assert.Equal("external-resources", result.Tags[1]);

            // Имена угроз
            Assert.Empty(result.ThreatNames);

            // Исходящие ссылки
            Assert.Single(result.OutgoingLinks);
            Assert.Equal("https://example.com/other", result.OutgoingLinks[0]);

            // Редиректы
            Assert.Equal(2, result.RedirectionChain.Count);
            Assert.Equal("https://example.com/page", result.RedirectionChain[0]);
            Assert.Equal("https://example.com/page/", result.RedirectionChain[1]);

            // Вычисляемые свойства
            Assert.Equal(93, result.TotalEngines);
            Assert.False(result.IsMalicious);
            Assert.Equal(0.0, result.MaliciousPercentage);
        }
    }
}
