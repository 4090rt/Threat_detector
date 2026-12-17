using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Parsers.ParseDomainRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersDomain
{
    public class ParserVirusTotalDomainTest
    {

        [Fact]
        public async Task TestMethodParseDomainVirusTotal()
        {
            var loggerMock = new Moq.Mock<Microsoft.Extensions.Logging.ILogger<ParseVirsutTotalDomain>>();

            var json = """
            {
                "data": {
                "id": "mooo.com",
                "attributes": {
                "reputation": -38
                    }
                }
            }
            """;
            ReadOnlyMemory<byte> jsonbytes = Encoding.UTF8.GetBytes(json);

            var parse = new ParseVirsutTotalDomain(loggerMock.Object);

            var result = await parse.ParseMethod(jsonbytes, CancellationToken.None).ConfigureAwait(false);

            Assert.Equal("mooo.com", result.DomainId);
            Assert.Equal(-38, result.Reputation);
        }
    }
}
