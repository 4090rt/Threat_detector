using Moq;
using System;
using System.Collections.Generic;
using System.Text;
using Threat_detector.Parsers.ParseHostRequest;
using Xunit;

namespace Threat_detector.Tests.Parsers.ParsersURL
{
    public class ParserMetaDefenderURLTest
    {
        [Fact]
        public async Task TestedMetadefenderURL()
        {
            var moqLogger = new Mock<Microsoft.Extensions.Logging.ILogger<ParsedMetaDefenderURL>>();

            var jsonMetaDefender = """
{
    "address": "https://learn.microsoft.com/ru-ru/ssms/quickstarts/ssms-connect-query-sql-server?tabs=modern",
    "lookup_results": {
        "start_time": "2026-12-17T14:23:38.736Z",
        "detected_by": 0,
        "sources": [
            {
                "provider": "Offline Reputation",
                "assessment": "benign",
                "category": "",
                "detect_time": "",
                "update_time": "2026-12-17T14:23:38.792Z",
                "status": 0
            },
            {
                "provider": "webroot.com",
                "assessment": "trustworthy",
                "category": "Business and Economy;Computer and Internet Info",
                "detect_time": "",
                "update_time": "2026-12-17T14:23:38.791Z",
                "status": 0
            }
        ]
    },
    "whois": {
        "url": "https://learn.microsoft.com/ru-ru/ssms/quickstarts/ssms-connect-query-sql-server?tabs=modern",
        "domain_name": "microsoft.com",
        "audit_update_date": "2026-07-18",
        "contact_email": "",
        "create_date": "1991-05-02",
        "expire_date": "2027-05-03",
        "name_servers": "ns1-39.azure-dns.com, ns2-39.azure-dns.net",
        "registrar_name": "Markmonitor Inc.",
        "reg_create_date": "1991-05-02 00:00:00 UTC",
        "reg_expire_date": "2027-05-03 00:00:00 UTC",
        "reg_update_date": "2026-01-29 00:00:00 UTC",
        "registrant_organization": "Microsoft Corporation",
        "registrant_name": "Domain Administrator",
        "registrant_street": "",
        "registrant_city": "Redmond",
        "registrant_state": "WA",
        "registrant_postal_code": "98052",
        "registrant_country": "US",
        "registrant_email": "admin@domains.microsoft",
        "registrant_phone": "1425882808014259367329"
    }
}
""";

            ReadOnlyMemory<byte> jsonbytes = Encoding.UTF8.GetBytes(jsonMetaDefender);

            var parsed = new ParsedMetaDefenderURL(moqLogger.Object);

            var result = await parsed.ParsedMethod(jsonbytes, CancellationToken.None);

            // Основные поля
            Assert.Equal("https://learn.microsoft.com/ru-ru/ssms/quickstarts/ssms-connect-query-sql-server?tabs=modern", result.Address);
            Assert.Equal("2026-12-17T14:23:38.736Z", result.LookupStartTime);
            Assert.Equal(0, result.DetectedBy);
            Assert.Equal(2, result.SourcesCount);

            // Источники
            Assert.Equal(2, result.SourcesSummary.Count);
            Assert.Equal("Offline Reputation:benign", result.SourcesSummary[0]);
            Assert.Equal("webroot.com:trustworthy", result.SourcesSummary[1]);

            // WHOIS
            Assert.Equal("microsoft.com", result.WhoisDomainName);
            Assert.Equal("Markmonitor Inc.", result.WhoisRegistrarName);
            Assert.Equal("1991-05-02", result.WhoisCreateDate);
            Assert.Equal("2027-05-03", result.WhoisExpireDate);
            Assert.Equal("ns1-39.azure-dns.com, ns2-39.azure-dns.net", result.WhoisNameServers);
            Assert.Equal("2026-07-18", result.WhoisAuditUpdateDate);
            Assert.Equal("", result.WhoisContactEmail);
            Assert.Equal("1991-05-02 00:00:00 UTC", result.WhoisRegCreateDate);
            Assert.Equal("2027-05-03 00:00:00 UTC", result.WhoisRegExpireDate);
            Assert.Equal("2026-01-29 00:00:00 UTC", result.WhoisRegUpdateDate);
            Assert.Equal("Microsoft Corporation", result.WhoisRegistrantOrganization);
            Assert.Equal("Domain Administrator", result.WhoisRegistrantName);
            Assert.Equal("", result.WhoisRegistrantStreet);
            Assert.Equal("Redmond", result.WhoisRegistrantCity);
            Assert.Equal("WA", result.WhoisRegistrantState);
            Assert.Equal("98052", result.WhoisRegistrantPostalCode);
            Assert.Equal("US", result.WhoisRegistrantCountry);
            Assert.Equal("admin@domains.microsoft", result.WhoisRegistrantEmail);
            Assert.Equal("1425882808014259367329", result.WhoisRegistrantPhone);
        }
    }
}
