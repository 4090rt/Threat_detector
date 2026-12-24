using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Xunit;

namespace Threat_detector.Tests.TestFabricComand
{
    public class TestFabric
    {
        private readonly FactoryClassCommands _factory = new FactoryClassCommands();

        [Fact]
        public void TestCreateDomainChecks_VirusTotal()
        {
            const string _commandSQLite = "createtablevirustotaldomains";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS DomainChecks_VirusTotal(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "DomainId TEXT NOT NULL," +
                "DomainType TEXT," +
                "Tld TEXT," +
                "Registrar TEXT," +
                "Reputation INTEGER," +
                "CreationDate INTEGER," +
                "ExpirationDate INTEGER," +
                "LastUpdateDate INTEGER," +
                "LastModificationDate INTEGER," +
                "LastAnalysisDate INTEGER," +
                "FirstSeenDate INTEGER," +
                "WhoisDate INTEGER," +
                "LastDnsRecordsDate INTEGER," +
                "Whois TEXT," +
                "MaliciousCount INTEGER," +
                "SuspiciousCount INTEGER," +
                "UndetectedCount INTEGER," +
                "HarmlessCount INTEGER," +
                "TimeoutCount INTEGER," +
                "TotalVotesHarmless INTEGER," +
                "TotalVotesMalicious INTEGER," +
                "Categories TEXT," +
                "Tags TEXT," +
                "DnsRecords TEXT," +
                "RdapObjectClassName TEXT," +
                "RdapLdhName TEXT," +
                "RdapHandle TEXT," +
                "RdapStatus TEXT," +
                "RdapDelegationSigned INTEGER," +
                "RdapZoneSigned INTEGER," +
                "RdapMaxSigLife INTEGER," +
                "RdapNameservers TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestCreateDomainChecks_MetaDefender()
        {
            const string _commandSQLite = "createtablemetadefenderdomain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS DomainChecks_MetaDefender (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "Address TEXT NOT NULL," +
                "LookupStartTime TEXT," +
                "DetectedBy INTEGER," +
                "SourcesCount INTEGER," +
                "BenignCount INTEGER," +
                "SourcesSummary TEXT," +
                "WhoisDomainName TEXT," +
                "WhoisRegistrarName TEXT," +
                "WhoisCreateDate TEXT," +
                "WhoisExpireDate TEXT," +
                "WhoisNameServers TEXT," +
                "WhoisAuditUpdateDate TEXT," +
                "WhoisContactEmail TEXT," +
                " WhoisRegCreateDate TEXT," +
                "WhoisRegExpireDate TEXT," +
                "WhoisRegUpdateDate TEXT," +
                "WhoisRegistrantOrganization TEXT," +
                "WhoisRegistrantName TEXT," +
                "WhoisRegistrantStreet TEXT," +
                "WhoisRegistrantCity TEXT," +
                "WhoisRegistrantState TEXT," +
                "WhoisRegistrantPostalCode TEXT," +
                "WhoisRegistrantCountry TEXT," +
                "WhoisRegistrantEmail TEXT," +
                "WhoisRegistrantPhone TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestCreateDomainChecks_URLhaus()
        {
            const string _commandSQLite = "createtableurlhausdomains";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS DomainChecks_URLhaus (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "QueryStatus TEXT," +
                "UrlhausReference TEXT," +
                "Host TEXT NOT NULL," +
                "FirstSeen TEXT," +
                "UrlCount TEXT," +
                "SpamhausDbl TEXT," +
                "Surbl TEXT," +
                "Urls TEXT," +
                "Threats TEXT," +
                "Tags TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestInsertVirusTotalDomain()
        {
            const string _commandSQLite = "insertvirsuttotaldomain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO DomainChecks_VirusTotal (" +
                "DomainId, DomainType, Tld, Registrar, Reputation," +
                "CreationDate, ExpirationDate, LastUpdateDate, LastModificationDate," +
                "LastAnalysisDate, FirstSeenDate, WhoisDate, LastDnsRecordsDate," +
                "Whois, MaliciousCount, SuspiciousCount, UndetectedCount," +
                "HarmlessCount, TimeoutCount, TotalVotesHarmless, TotalVotesMalicious," +
                "Categories, Tags, DnsRecords, RdapObjectClassName, RdapLdhName," +
                "RdapHandle, RdapStatus, RdapDelegationSigned, RdapZoneSigned," +
                "RdapMaxSigLife, RdapNameservers) VALUES (@DomainId," +
                "@DomainType, " +
                "@Tld," +
                "@Registrar," +
                "@Reputation," +
                "@CreationDate," +
                "@ExpirationDate," +
                "@LastUpdateDate," +
                "@LastModificationDate," +
                "@LastAnalysisDate," +
                "@FirstSeenDate," +
                "@WhoisDate," +
                "@LastDnsRecordsDate," +
                "@Whois," +
                "@MaliciousCount," +
                "@SuspiciousCount," +
                "@UndetectedCount," +
                "@HarmlessCount," +
                "@TimeoutCount," +
                "@TotalVotesHarmless," +
                "@TotalVotesMalicious," +
                "@Categories," +
                "@Tags," +
                "@DnsRecords," +
                "@RdapObjectClassName," +
                "@RdapLdhName," +
                "@RdapHandle," +
                "@RdapStatus," +
                "@RdapDelegationSigned," +
                "@RdapZoneSigned," +
                "@RdapMaxSigLife," +
                "@RdapNameservers) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestInsertMetaDefenderDomain()
        {
            const string _commandSQLite = "insertmetadefenderdomain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO DomainChecks_MetaDefender (" +
                "Address," +
                "LookupStartTime," +
                "DetectedBy," +
                "SourcesCount," +
                "BenignCount," +
                "SourcesSummary," +
                "WhoisDomainName," +
                "WhoisRegistrarName," +
                "WhoisCreateDate," +
                "WhoisExpireDate," +
                "WhoisNameServers," +
                "WhoisAuditUpdateDate," +
                "WhoisContactEmail," +
                "WhoisRegCreateDate," +
                "WhoisRegExpireDate," +
                "WhoisRegUpdateDate," +
                "WhoisRegistrantOrganization," +
                "WhoisRegistrantName," +
                "WhoisRegistrantStreet," +
                "WhoisRegistrantCity," +
                "WhoisRegistrantState," +
                "WhoisRegistrantPostalCode," +
                "WhoisRegistrantCountry," +
                "WhoisRegistrantEmail," +
                "WhoisRegistrantPhone" +
                ") VALUES (" +
                "@Address, @LookupStartTime, @DetectedBy, @SourcesCount, @BenignCount," +
                "@SourcesSummary, @WhoisDomainName, @WhoisRegistrarName, @WhoisCreateDate," +
                "@WhoisExpireDate, @WhoisNameServers, @WhoisAuditUpdateDate, @WhoisContactEmail," +
                "@WhoisRegCreateDate, @WhoisRegExpireDate, @WhoisRegUpdateDate," +
                "@WhoisRegistrantOrganization, @WhoisRegistrantName, @WhoisRegistrantStreet," +
                "@WhoisRegistrantCity, @WhoisRegistrantState, @WhoisRegistrantPostalCode," +
                "@WhoisRegistrantCountry, @WhoisRegistrantEmail, @WhoisRegistrantPhone) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestInsertURLHausDomain()
        {
            const string _commandSQLite = "inserturlhausdomain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO DomainChecks_URLhaus (" +
                "QueryStatus," +
                "UrlhausReference," +
                "Host," +
                "FirstSeen," +
                "UrlCount," +
                "SpamhausDbl," +
                "Surbl," +
                "Urls," +
                "Threats," +
                "Tags) VALUES (" +
                "@QueryStatus," +
                "@UrlhausReference," +
                "@Host," +
                "@FirstSeen," +
                "@UrlCount," +
                "@SpamhausDbl," +
                "@Surbl," +
                "@Urls," +
                "@Threats," +
                "@Tags) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestCreateDomainGeneral()
        {
            const string _commandSQLite = "createdomaingeneral";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS DomainGeneral(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "DomainName TEXT NOT NULL," +
                "DateATC DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "VirusTotalID INTEGER," +
                "MetaDefenderID INTEGER," +
                "URLHausID INTEGER)" +
                "FOREIGN KEY (VirusTotalID) REFERENCES DomainChecks_VirusTotal(Id)," +
                "FOREIGN KEY (MetaDefenderID) REFERENCES DomainChecks_MetaDefender(Id)," +
                "FOREIGN KEY (URLHausID) REFERENCES DomainChecks_URLhaus(Id))", result.CommandM());
        }

        [Fact]
        public void TestInsertDomainGeneral()
        {
            const string _commandSQLite = "insertdomaingeneral";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO DomainGeneral (DomainName," +
                "DateATC," +
                "VirusTotalID," +
                "MetaDefenderID," +
                "URLHausID)" +
                "VALUES (@DomainName," +
                "@DateATC," +
                "@VirusTotalID," +
                "@MetaDefenderID," +
                "@URLHausID) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestSelectDomains()
        {
            const string _commandSQLite = "selectdomains";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM DomainGeneral WHERE DomainName = @DomainName", result.CommandM());
        }

        [Fact]
        public void TestContainsDomains()
        {
            const string _commandSQLite = "containsdomains";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM DomainGeneral WHERE DomainName = @DomainName", result.CommandM());
        }

        [Fact]
        public void TestSelectDomainVirusTotal()
        {
            const string _commandSQLite = "selectdomainv";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM DomainChecks_VirusTotal WHERE Id = @Id", result.CommandM());
        }

        [Fact]
        public void TestSelectDomainMetaDefender()
        {
            const string _commandSQLite = "selectdomainm";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM DomainChecks_MetaDefender WHERE Id = @Id", result.CommandM());
        }

        [Fact]
        public void TestSelectDomainURLhaus()
        {
            const string _commandSQLite = "selectdomainu";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM DomainChecks_URLhaus WHERE Id = @Id", result.CommandM());
        }

        [Fact]
        public void TestCreateMainTable()
        {
            const string _commandSQLite = "createmain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS MainTable(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "Operation_type TEXT NOT NULL," +
                "object_value TEXT NOT NULL," +
                "DateATC TEXT NOT NULL," +
                "GeneralDomain INTEGER," +
                "GeneralURL INTEGER," +
                "GeneralFile INTEGER," +
                "FOREIGN KEY (GeneralDomain) REFERENCES DomainGeneral(Id))", result.CommandM());
        }

        [Fact]
        public void TestInsertMainTable()
        {
            const string _commandSQLite = "insertmain";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO MainTable(" +
                "Operation_type," +
                "object_value," +
                "DateATC," +
                "GeneralDomain," +
                "GeneralURL," +
                "GeneralFile) VALUES(" +
                "@Operation_type," +
                "@object_value," +
                "@DateATC," +
                "@GeneralDomain," +
                "@GeneralURL," +
                "@GeneralFile)", result.CommandM());
        }

        [Fact]
        public void TestFabricMethod_UnknownCommand_ThrowsInvalidOperationException()
        {
            var factory = new FactoryClassCommands();

            var ex = Assert.Throws<InvalidOperationException>(() =>
                factory.FabricMethod("unknowncommand"));

            Assert.Contains("Неизвестный нейминг команды: unknowncommand", ex.Message);
        }

        [Fact]
        public void TestCreateTableVirusTotalUrls()
        {
            const string _commandSQLite = "createtablevirustotalurls";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS UrlChecks_VirusTotal(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "UrlId TEXT NOT NULL," +
                "UrlType TEXT," +
                "Url TEXT," +
                "LastFinalUrl TEXT," +
                "Reputation INTEGER," +
                "Tld TEXT," +
                "WebCategory TEXT," +
                "Title TEXT," +
                "UserAgent TEXT," +
                "ProxyCountry TEXT," +
                "CreationDate INTEGER," +
                "FirstSubmissionDate INTEGER," +
                "LastSubmissionDate INTEGER," +
                "TimesSubmitted INTEGER," +
                "LastAnalysisDate INTEGER," +
                "LastModificationDate INTEGER," +
                "LastHttpResponseCode INTEGER," +
                "LastHttpResponseContentLength INTEGER," +
                "LastHttpResponseContentSha256 TEXT," +
                "Whois TEXT," +
                "MaliciousCount INTEGER," +
                "SuspiciousCount INTEGER," +
                "UndetectedCount INTEGER," +
                "HarmlessCount INTEGER," +
                "TimeoutCount INTEGER," +
                "TotalVotesHarmless INTEGER," +
                "TotalVotesMalicious INTEGER," +
                "Categories TEXT," +
                "Tags TEXT," +
                "ThreatNames TEXT," +
                "OutgoingLinks TEXT," +
                "RedirectionChain TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestCreateTableMetaDefenderUrls()
        {
            const string _commandSQLite = "createtablemetadefenderurls";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS UrlChecks_MetaDefender (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "Address TEXT NOT NULL," +
                "LookupStartTime TEXT," +
                "DetectedBy INTEGER," +
                "SourcesCount INTEGER," +
                "SourcesSummary TEXT," +
                "WhoisDomainName TEXT," +
                "WhoisRegistrarName TEXT," +
                "WhoisCreateDate TEXT," +
                "WhoisExpireDate TEXT," +
                "WhoisNameServers TEXT," +
                "WhoisAuditUpdateDate TEXT," +
                "WhoisContactEmail TEXT," +
                "WhoisRegCreateDate TEXT," +
                "WhoisRegExpireDate TEXT," +
                "WhoisRegUpdateDate TEXT," +
                "WhoisRegistrantOrganization TEXT," +
                "WhoisRegistrantName TEXT," +
                "WhoisRegistrantStreet TEXT," +
                "WhoisRegistrantCity TEXT," +
                "WhoisRegistrantState TEXT," +
                "WhoisRegistrantPostalCode TEXT," +
                "WhoisRegistrantCountry TEXT," +
                "WhoisRegistrantEmail TEXT," +
                "WhoisRegistrantPhone TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestCreateTableURLHausUrls()
        {
            const string _commandSQLite = "createtableurlhausurls";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS UrlChecks_URLhaus (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "QueryStatus TEXT," +
                "IdUrlhaus TEXT," +
                "UrlhausReference TEXT," +
                "Url TEXT NOT NULL," +
                "UrlStatus TEXT," +
                "UrlHost TEXT," +
                "DateAdded TEXT," +
                "LastOnline TEXT," +
                "Threat TEXT," +
                "SpamhausDbl TEXT," +
                "Surbl TEXT," +
                "Reporter TEXT," +
                "Larted TEXT," +
                "TakedownTimeSeconds TEXT," +
                "Tags TEXT," +
                "PayloadFilenames TEXT," +
                "PayloadSignatures TEXT," +
                "PayloadFileTypes TEXT," +
                "PayloadSha256 TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))", result.CommandM());
        }

        [Fact]
        public void TestInsertVirusTotalUrl()
        {
            const string _commandSQLite = "insertvirustotalurl";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO UrlChecks_VirusTotal (" +
                "UrlId, UrlType, Url, LastFinalUrl, Reputation," +
                "Tld, WebCategory, Title, UserAgent, ProxyCountry," +
                "CreationDate, FirstSubmissionDate, LastSubmissionDate, TimesSubmitted," +
                "LastAnalysisDate, LastModificationDate, LastHttpResponseCode," +
                "LastHttpResponseContentLength, LastHttpResponseContentSha256," +
                "Whois, MaliciousCount, SuspiciousCount, UndetectedCount," +
                "HarmlessCount, TimeoutCount, TotalVotesHarmless, TotalVotesMalicious," +
                "Categories, Tags, ThreatNames, OutgoingLinks, RedirectionChain) VALUES (" +
                "@UrlId, @UrlType, @Url, @LastFinalUrl, @Reputation," +
                "@Tld, @WebCategory, @Title, @UserAgent, @ProxyCountry," +
                "@CreationDate, @FirstSubmissionDate, @LastSubmissionDate, @TimesSubmitted," +
                "@LastAnalysisDate, @LastModificationDate, @LastHttpResponseCode," +
                "@LastHttpResponseContentLength, @LastHttpResponseContentSha256," +
                "@Whois, @MaliciousCount, @SuspiciousCount, @UndetectedCount," +
                "@HarmlessCount, @TimeoutCount, @TotalVotesHarmless, @TotalVotesMalicious," +
                "@Categories, @Tags, @ThreatNames, @OutgoingLinks, @RedirectionChain) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestInsertMetaDefenderUrl()
        {
            const string _commandSQLite = "insertmetadefenderurl";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO UrlChecks_MetaDefender (" +
                "Address, LookupStartTime, DetectedBy, SourcesCount, SourcesSummary," +
                "WhoisDomainName, WhoisRegistrarName, WhoisCreateDate, WhoisExpireDate," +
                "WhoisNameServers, WhoisAuditUpdateDate, WhoisContactEmail," +
                "WhoisRegCreateDate, WhoisRegExpireDate, WhoisRegUpdateDate," +
                "WhoisRegistrantOrganization, WhoisRegistrantName, WhoisRegistrantStreet," +
                "WhoisRegistrantCity, WhoisRegistrantState, WhoisRegistrantPostalCode," +
                "WhoisRegistrantCountry, WhoisRegistrantEmail, WhoisRegistrantPhone" +
                ") VALUES (" +
                "@Address, @LookupStartTime, @DetectedBy, @SourcesCount, @SourcesSummary," +
                "@WhoisDomainName, @WhoisRegistrarName, @WhoisCreateDate, @WhoisExpireDate," +
                "@WhoisNameServers, @WhoisAuditUpdateDate, @WhoisContactEmail," +
                "@WhoisRegCreateDate, @WhoisRegExpireDate, @WhoisRegUpdateDate," +
                "@WhoisRegistrantOrganization, @WhoisRegistrantName, @WhoisRegistrantStreet," +
                "@WhoisRegistrantCity, @WhoisRegistrantState, @WhoisRegistrantPostalCode," +
                "@WhoisRegistrantCountry, @WhoisRegistrantEmail, @WhoisRegistrantPhone) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestInsertURLHausUrl()
        {
            const string _commandSQLite = "inserturlhausurl";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO UrlChecks_URLhaus (" +
                "QueryStatus, IdUrlhaus, UrlhausReference, Url, UrlStatus," +
                "UrlHost, DateAdded, LastOnline, Threat," +
                "SpamhausDbl, Surbl, Reporter, Larted, TakedownTimeSeconds," +
                "Tags, PayloadFilenames, PayloadSignatures, PayloadFileTypes, PayloadSha256) VALUES (" +
                "@QueryStatus, @IdUrlhaus, @UrlhausReference, @Url, @UrlStatus," +
                "@UrlHost, @DateAdded, @LastOnline, @Threat," +
                "@SpamhausDbl, @Surbl, @Reporter, @Larted, @TakedownTimeSeconds," +
                "@Tags, @PayloadFilenames, @PayloadSignatures, @PayloadFileTypes, @PayloadSha256) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestCreateUrlGeneral()
        {
            const string _commandSQLite = "createurlgeneral";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("CREATE TABLE IF NOT EXISTS UrlGeneral(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "UrlName TEXT NOT NULL," +
                "DateATC DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "VirusTotalID INTEGER," +
                "MetaDefenderID INTEGER," +
                "URLHausID INTEGER)" +
                "FOREIGN KEY (VirusTotalID) REFERENCES UrlChecks_VirusTotal(Id)," +
                "FOREIGN KEY (MetaDefenderID) REFERENCES UrlChecks_MetaDefender(Id)," +
                "FOREIGN KEY (URLHausID) REFERENCES UrlChecks_URLhaus(Id))", result.CommandM());
        }

        [Fact]
        public void TestInsertUrlGeneral()
        {
            const string _commandSQLite = "inserturlgeneral";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("INSERT INTO UrlGeneral (UrlName," +
                "DateATC," +
                "VirusTotalID," +
                "MetaDefenderID," +
                "URLHausID)" +
                "VALUES (@UrlName," +
                "@DateATC," +
                "@VirusTotalID," +
                "@MetaDefenderID," +
                "@URLHausID) SELECT last_insert_rowid();", result.CommandM());
        }

        [Fact]
        public void TestSelectUrls()
        {
            const string _commandSQLite = "selecturls";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM UrlGeneral WHERE UrlName = @U", result.CommandM());
        }

        [Fact]
        public void TestSelectUrlVirusTotal()
        {
            const string _commandSQLite = "selecturlv";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM UrlChecks_VirusTotal WHERE Id = @Id", result.CommandM());
        }

        [Fact]
        public void TestSelectUrlMetaDefender()
        {
            const string _commandSQLite = "selecturlm";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM UrlChecks_MetaDefender WHERE Id = @Id", result.CommandM());
        }

        [Fact]
        public void TestSelectUrlURLhaus()
        {
            const string _commandSQLite = "selecturlu";

            var result = _factory.FabricMethod(_commandSQLite);

            Assert.Equal("SELECT * FROM UrlChecks_URLhaus WHERE Id = @Id", result.CommandM());
        }
    }
}
