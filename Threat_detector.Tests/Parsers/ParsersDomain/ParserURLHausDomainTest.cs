using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.Parsers.ParseDomainRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersDomain
{
    public class ParserURLHausDomainTest
    {
        [Theory]
        [InlineData("ok","example.com","6")]
        [InlineData("ok","mooo.com","12")]
        public async Task TestMethodURLHausDomain(string a, string b, string c)
        { 
            var loggerMoq = new Moq.Mock<Microsoft.Extensions.Logging.ILogger<ParseUrlhausDomain>>();

            var json = $$"""
            {
                "query_status": "{{a}}",
                "host": "{{b}}",
                "url_count": "{{c}}",
                "urlhaus_reference": "https://urlhaus.abuse.ch/host/{{b}}/"
            }
            """;
            ReadOnlyMemory<byte> jsonBytes = Encoding.UTF8.GetBytes(json);

           var parse = new ParseUrlhausDomain(loggerMoq.Object);

            var result = await parse.ParseMethod(jsonBytes, CancellationToken.None);

            Assert.Equal(a, result.QueryStatus);
            Assert.Equal(b, result.Host);
            Assert.Equal(c, result.UrlCount);
        }
    }
}
