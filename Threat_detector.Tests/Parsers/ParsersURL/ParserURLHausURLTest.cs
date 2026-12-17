using Moq;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Threat_detector.Parsers.ParseHostRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersURL
{
    public class ParserURLHausURLTest
    {
        [Fact]
        public async Task TestedURLHausURL()
        { 
            var moqLogger = new Mock<Microsoft.Extensions.Logging.ILogger<ParsedURLHausURL>>();

            var jsonUrlhaus = """
{
    "query_status": "ok",
    "id": "105821",
    "urlhaus_reference": "https://urlhaus.abuse.ch/url/105821/",
    "url": "http://sskymedia.com/VMYB-ht_JAQo-gi/INV/99401FORPO/20673114777/US/Outstanding-Invoices/",
    "url_status": "offline",
    "host": "sskymedia.com",
    "date_added": "2019-01-19 01:33:26 UTC",
    "last_online": "2019-01-21 16:XX:XX UTC",
    "threat": "malware_download",
    "blacklists": {
        "spamhaus_dbl": "not listed",
        "surbl": "not listed"
    },
    "reporter": "Cryptolaemus1",
    "larted": "true",
    "takedown_time_seconds": "225385",
    "tags": ["emotet", "epoch2", "heodo"],
    "payloads": [
        {
            "firstseen": "2019-01-19",
            "filename": "676860772178.doc",
            "file_type": "doc",
            "response_size": "172752",
            "response_md5": "cf6bc359bc8a667c1b8d241e9591f392",
            "response_sha256": "72820698de9b69166ab226b99ccf70f3f58345b88246f7d5e4e589c21dd44435",
            "urlhaus_download": "https://urlhaus-api.abuse.ch/v1/download/72820698de9b69166ab226b99ccf70f3f58345b88246f7d5e4e589c21dd44435/",
            "signature": "Heodo",
            "virustotal": {
                "result": "18 / 58",
                "percent": "31.03",
                "link": "https://www.virustotal.com/file/72820698de9b69166ab226b99ccf70f3f58345b88246f7d5e4e589c21dd44435/analysis/1547876224/"
            },
            "imphash": null,
            "ssdeep": null,
            "tlsh": null
        }
    ]
}
""";

            ReadOnlyMemory<byte> jsonbytes = Encoding.UTF8.GetBytes(jsonUrlhaus);

            var parser = new ParsedURLHausURL(moqLogger.Object);

            var result = await parser.ParsedMethod(jsonbytes, CancellationToken.None);

            // Основные поля
            Assert.Equal("ok", result.QueryStatus);
            Assert.Equal("105821", result.Id);
            Assert.Equal("https://urlhaus.abuse.ch/url/105821/", result.UrlhausReference);
            Assert.Equal("http://sskymedia.com/VMYB-ht_JAQo-gi/INV/99401FORPO/20673114777/US/Outstanding-Invoices/", result.Url);
            Assert.Equal("offline", result.UrlStatus);
            Assert.Equal("sskymedia.com", result.UrlHost);
            Assert.Equal("2019-01-19 01:33:26 UTC", result.DateAdded);
            Assert.Equal("2019-01-21 16:XX:XX UTC", result.LastOnline);
            Assert.Equal("malware_download", result.Threat);

            // Черные списки
            Assert.Equal("not listed", result.SpamhausDbl);
            Assert.Equal("not listed", result.Surbl);

            // Репорт и прочее
            Assert.Equal("Cryptolaemus1", result.Reporter);
            Assert.Equal("true", result.Larted);
            Assert.Equal("225385", result.TakedownTimeSeconds);

            // Теги
            Assert.Equal(3, result.Tags.Count);
            Assert.Equal("emotet", result.Tags[0]);
            Assert.Equal("epoch2", result.Tags[1]);
            Assert.Equal("heodo", result.Tags[2]);

            // Полезные нагрузки
            Assert.Single(result.PayloadFilenames);
            Assert.Equal("676860772178.doc", result.PayloadFilenames[0]);

            Assert.Single(result.PayloadSignatures);
            Assert.Equal("Heodo", result.PayloadSignatures[0]);

            Assert.Single(result.PayloadFileTypes);
            Assert.Equal("doc", result.PayloadFileTypes[0]);

            Assert.Single(result.PayloadSha256);
            Assert.Equal("72820698de9b69166ab226b99ccf70f3f58345b88246f7d5e4e589c21dd44435", result.PayloadSha256[0]);
        }
    }
}
