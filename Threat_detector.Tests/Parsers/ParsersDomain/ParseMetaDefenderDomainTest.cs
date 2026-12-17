using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.Parsers.ParseDomainRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersDomain
{
    public class ParseMetaDefenderDomainTest
    {
        [Fact]
        public async Task TestedMetaDefenderDomain()
        { 
            var loggerMoq = new Moq.Mock<Microsoft.Extensions.Logging.ILogger<ParseMetaDefenderDomain>>();

            var json = """
            {
                "address": "mooo.com",
                "lookup_results": {
                    "detected_by": 0
                },
                "whois": {
                    "url": "mooo.com",
                    "domain_name": "mooo.com"
                }
            }
            """;

            ReadOnlyMemory<byte> jsonbutes = Encoding.UTF8.GetBytes(json);

            var parser = new ParseMetaDefenderDomain(loggerMoq.Object);

            var result = await parser.ParseMethod(jsonbutes, CancellationToken.None);

            Assert.Equal("mooo.com", result.Address);
            Assert.Equal(0, result.DetectedBy);
            Assert.Equal("mooo.com", result.WhoisDomainName);
        }
    }
}
