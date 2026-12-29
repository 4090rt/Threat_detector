using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.GeneralSourceTablesCreate;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.SelectRequest;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.Extensions;
using static System.Net.Mime.MediaTypeNames;

namespace Threat_detector.DataBase.CreateTables.FabricCommand
{
    public interface FabricCommand
    {
        public string CommandM();
    }

    public class CreateTableVirusTotalDomainsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS DomainChecks_VirusTotal(" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableMetaDefenderDomainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS DomainChecks_MetaDefender (" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableURLHausDomainsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS DomainChecks_URLhaus (" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class InsertVirsutTotalDomainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO DomainChecks_VirusTotal (" +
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
                "@RdapNameservers) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class InsertMetaDefenderDomainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO DomainChecks_MetaDefender (" +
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
                "@WhoisRegistrantCountry, @WhoisRegistrantEmail, @WhoisRegistrantPhone) SELECT last_insert_rowid();";

            return command;
        }
    }

    public class InsertURLHausDomainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO DomainChecks_URLhaus (" +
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
                "@Tags) SELECT last_insert_rowid();";

            return command;
        }
    }

    public class CrateDomainGeneralF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS DomainGeneral(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "DomainName TEXT NOT NULL," +
                "DateATC DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "VirusTotalID INTEGER," +
                "MetaDefenderID INTEGER," +
                "URLHausID INTEGER)" +
                "FOREIGN KEY (VirusTotalID) REFERENCES DomainChecks_VirusTotal(Id)," +
                "FOREIGN KEY (MetaDefenderID) REFERENCES DomainChecks_MetaDefender(Id)," +
                "FOREIGN KEY (URLHausID) REFERENCES DomainChecks_URLhaus(Id))";
            return command;
        }
    }

    public class InsertDomainGeneralF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO DomainGeneral (DomainName," +
                "DateATC," +
                "VirusTotalID," +
                "MetaDefenderID," +
                "URLHausID)" +
                "VALUES (@DomainName," +
                "@DateATC," +
                "@VirusTotalID," +
                "@MetaDefenderID," +
                "@URLHausID) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class SelectDomainsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM DomainGeneral WHERE DomainName = @DomainName";
            return command;
        }
    }

    public class ContainsDomainsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM DomainGeneral WHERE DomainName = @DomainName";
            return command;
        }
    }
    public class SelectDomainVF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM DomainChecks_VirusTotal WHERE Id = @Id";
            return command;
        }
    }

    public class SelectDomainMF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM DomainChecks_MetaDefender WHERE Id = @Id";
            return command;
        }
    }

    public class SelectDomainUF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM DomainChecks_URLhaus WHERE Id = @Id";
            return command;
        }
    }

    public class CreateMainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS MainTable(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "Operation_type TEXT NOT NULL," +
                "object_value TEXT NOT NULL," +
                "DateATC TEXT NOT NULL," +
                "GeneralDomain INTEGER," +
                "GeneralURL INTEGER," +
                "GeneralFile INTEGER," +
                "FOREIGN KEY (GeneralDomain) REFERENCES DomainGeneral(Id))";
            return command;
        }
    }

    public class InsertMainF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO MainTable(" +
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
                "@GeneralFile)";
            return command;
        }
    }
    public class CreateTableVirusTotalUrlsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS UrlChecks_VirusTotal(" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableMetaDefenderUrlsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS UrlChecks_MetaDefender (" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableURLHausUrlsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS UrlChecks_URLhaus (" +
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
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class InsertVirusTotalUrlF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO UrlChecks_VirusTotal (" +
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
                "@Categories, @Tags, @ThreatNames, @OutgoingLinks, @RedirectionChain) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class InsertMetaDefenderUrlF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO UrlChecks_MetaDefender (" +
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
                "@WhoisRegistrantCountry, @WhoisRegistrantEmail, @WhoisRegistrantPhone) SELECT last_insert_rowid();";

            return command;
        }
    }

    public class InsertURLHausUrlF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO UrlChecks_URLhaus (" +
                "QueryStatus, IdUrlhaus, UrlhausReference, Url, UrlStatus," +
                "UrlHost, DateAdded, LastOnline, Threat," +
                "SpamhausDbl, Surbl, Reporter, Larted, TakedownTimeSeconds," +
                "Tags, PayloadFilenames, PayloadSignatures, PayloadFileTypes, PayloadSha256) VALUES (" +
                "@QueryStatus, @IdUrlhaus, @UrlhausReference, @Url, @UrlStatus," +
                "@UrlHost, @DateAdded, @LastOnline, @Threat," +
                "@SpamhausDbl, @Surbl, @Reporter, @Larted, @TakedownTimeSeconds," +
                "@Tags, @PayloadFilenames, @PayloadSignatures, @PayloadFileTypes, @PayloadSha256) SELECT last_insert_rowid();";

            return command;
        }
    }

    public class CreateTableUrlGeneralF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS UrlGeneral(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "UrlName TEXT NOT NULL," +
                "DateATC DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "VirusTotalID INTEGER," +
                "MetaDefenderID INTEGER," +
                "URLHausID INTEGER)" +
                "FOREIGN KEY (VirusTotalID) REFERENCES UrlChecks_VirusTotal(Id)," +
                "FOREIGN KEY (MetaDefenderID) REFERENCES UrlChecks_MetaDefender(Id)," +
                "FOREIGN KEY (URLHausID) REFERENCES UrlChecks_URLhaus(Id))";
            return command;
        }
    }

    public class InsertUrlGeneralF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO UrlGeneral (UrlName," +
                "DateATC," +
                "VirusTotalID," +
                "MetaDefenderID," +
                "URLHausID)" +
                "VALUES (@UrlName," +
                "@DateATC," +
                "@VirusTotalID," +
                "@MetaDefenderID," +
                "@URLHausID) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class ContainsURLF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlGeneral WHERE UrlName = @U";
            return command;
        }
    }

    public class SelectURLsF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlGeneral WHERE UrlName = @U";
            return command;
        }
    }

    public class SelectURLVF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlChecks_VirusTotal WHERE Id = @Id";
            return command;
        }
    }

    public class SelectURLMF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlChecks_MetaDefender WHERE Id = @Id";
            return command;
        }
    }

    public class SelectURLUF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlChecks_URLhaus WHERE Id = @Id";
            return command;
        }
    }

    public class CreateTableVirusTotalFilesF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS FileChecks_VirusTotal(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "FileId TEXT NOT NULL," +
                "FileTypeName TEXT," +
                "Md5 TEXT," +
                "Sha1 TEXT," +
                "Sha256 TEXT," +
                "Ssdeep TEXT," +
                "Tlsh TEXT," +
                "Reputation INTEGER," +
                "FileSize INTEGER," +
                "FileType TEXT," +
                "FileTypeDescription TEXT," +
                "Magic TEXT," +
                "FirstSubmissionDate INTEGER," +
                "LastSubmissionDate INTEGER," +
                "LastAnalysisDate INTEGER," +
                "LastModificationDate INTEGER," +
                "TimesSubmitted INTEGER," +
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
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableMetaDefenderFilesF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS FileChecks_MetaDefender (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "DataId TEXT NOT NULL," +
                "FileId TEXT," +
                "Sha256 TEXT," +
                "Sha1 TEXT," +
                "Status TEXT," +
                "InQueue INTEGER," +
                "QueuePriority INTEGER," +
                "Sandbox INTEGER," +
                "Stored INTEGER," +
                "ProcessProgressPercentage INTEGER," +
                "ProcessResult TEXT," +
                "ProcessBlockedReason TEXT," +
                "ProcessProfile TEXT," +
                "ScanResultsStartTime TEXT," +
                "ScanResultsTotalTime INTEGER," +
                "ScanResultsTotalAvs INTEGER," +
                "ScanResultsTotalDetectedAvs INTEGER," +
                "ScanResultsProgressPercentage INTEGER," +
                "ScanAllResultA TEXT," +
                "CurrentAvResultA TEXT," +
                "FileSize INTEGER," +
                "UploadTimestamp TEXT," +
                "FileInfoMd5 TEXT," +
                "FileInfoFileType TEXT," +
                "FileInfoFileTypeCategory TEXT," +
                "FileInfoFileTypeDescription TEXT," +
                "FileInfoFileTypeExtension TEXT," +
                "FileInfoEncryptionStrength TEXT," +
                "FileInfoDisplayName TEXT," +
                "FiletypeInfoFinalVerdict TEXT," +
                "FiletypeInfoVersion INTEGER," +
                "AigcdInfoFinalVerdict TEXT," +
                "AigcdInfoResultTemplateHash TEXT," +
                "AigcdInfoRetried INTEGER," +
                "SbomInfoErrCode INTEGER," +
                "SbomInfoErrDetails TEXT," +
                "RestVersion TEXT," +
                "ProcessingRegion TEXT," +
                "ShareFile INTEGER," +
                "PrivateProcessing INTEGER," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateTableURLHausFilesF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS FileChecks_URLhaus (" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "QueryStatus TEXT," +
                "Md5Hash TEXT," +
                "Sha256Hash TEXT," +
                "FileType TEXT," +
                "FileSize TEXT," +
                "Signature TEXT," +
                "FirstSeen TEXT," +
                "LastSeen TEXT," +
                "UrlCount TEXT," +
                "UrlhausDownload TEXT," +
                "VirusTotal TEXT," +
                "Imphash TEXT," +
                "Ssdeep TEXT," +
                "Tlsh TEXT," +
                "Magika TEXT," +
                "Urls TEXT," +
                "CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "ExpiresAt DATETIME DEFAULT datetime('now', '+7 days'))";
            return command;
        }
    }

    public class CreateFileGeneralF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "CREATE TABLE IF NOT EXISTS FileGeneral(" +
                "Id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "FileName TEXT NOT NULL," +
                "Datetime DATETIME DEFAULT CURRENT_TIMESTAMP," +
                "VirusTotalID INTEGER," +
                "MetaDefenderID INTEGER," +
                "URLHausID INTEGER)" +
                "FOREIGN KEY(VirusTotalID) REFERENCES FileChecks_VirusTotal(Id)," +
                "FOREIGN KEY (MetaDefenderID) REFERENCES FileChecks_MetaDefender(Id)," +
                "FOREIGN KEY (URLHausID) REFERENCES FileChecks_URLhaus(Id)";
            return command;
        }
    }

    public class InsertVirusTotalFileF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO FileChecks_VirusTotal (" +
                "FileId, FileTypeName, Md5, Sha1, Sha256, Ssdeep, Tlsh," +
                "Reputation, FileSize, FileType, FileTypeDescription, Magic," +
                "FirstSubmissionDate, LastSubmissionDate, LastAnalysisDate, LastModificationDate," +
                "TimesSubmitted, MaliciousCount, SuspiciousCount, UndetectedCount," +
                "HarmlessCount, TimeoutCount, TotalVotesHarmless, TotalVotesMalicious," +
                "Categories, Tags, ThreatNames) VALUES (" +
                "@FileId, @FileTypeName, @Md5, @Sha1, @Sha256, @Ssdeep, @Tlsh," +
                "@Reputation, @FileSize, @FileType, @FileTypeDescription, @Magic," +
                "@FirstSubmissionDate, @LastSubmissionDate, @LastAnalysisDate, @LastModificationDate," +
                "@TimesSubmitted, @MaliciousCount, @SuspiciousCount, @UndetectedCount," +
                "@HarmlessCount, @TimeoutCount, @TotalVotesHarmless, @TotalVotesMalicious," +
                "@Categories, @Tags, @ThreatNames) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class InsertMetaDefenderFileF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO FileChecks_MetaDefender (" +
                "DataId, FileId, Sha256, Sha1, Status, InQueue, QueuePriority," +
                "Sandbox, Stored, ProcessProgressPercentage, ProcessResult, ProcessBlockedReason," +
                "ProcessProfile, ScanResultsStartTime, ScanResultsTotalTime, ScanResultsTotalAvs," +
                "ScanResultsTotalDetectedAvs, ScanResultsProgressPercentage, ScanAllResultA," +
                "CurrentAvResultA, FileSize, UploadTimestamp, FileInfoMd5, FileInfoFileType," +
                "FileInfoFileTypeCategory, FileInfoFileTypeDescription, FileInfoFileTypeExtension," +
                "FileInfoEncryptionStrength, FileInfoDisplayName, FiletypeInfoFinalVerdict," +
                "FiletypeInfoVersion, AigcdInfoFinalVerdict, AigcdInfoResultTemplateHash," +
                "AigcdInfoRetried, SbomInfoErrCode, SbomInfoErrDetails, RestVersion," +
                "ProcessingRegion, ShareFile, PrivateProcessing) VALUES (" +
                "@DataId, @FileId, @Sha256, @Sha1, @Status, @InQueue, @QueuePriority," +
                "@Sandbox, @Stored, @ProcessProgressPercentage, @ProcessResult, @ProcessBlockedReason," +
                "@ProcessProfile, @ScanResultsStartTime, @ScanResultsTotalTime, @ScanResultsTotalAvs," +
                "@ScanResultsTotalDetectedAvs, @ScanResultsProgressPercentage, @ScanAllResultA," +
                "@CurrentAvResultA, @FileSize, @UploadTimestamp, @FileInfoMd5, @FileInfoFileType," +
                "@FileInfoFileTypeCategory, @FileInfoFileTypeDescription, @FileInfoFileTypeExtension," +
                "@FileInfoEncryptionStrength, @FileInfoDisplayName, @FiletypeInfoFinalVerdict," +
                "@FiletypeInfoVersion, @AigcdInfoFinalVerdict, @AigcdInfoResultTemplateHash," +
                "@AigcdInfoRetried, @SbomInfoErrCode, @SbomInfoErrDetails, @RestVersion," +
                "@ProcessingRegion, @ShareFile, @PrivateProcessing) SELECT last_insert_rowid();";
            return command;
        }
    }

    public class InsertURLHausFileF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO FileChecks_URLhaus (" +
                "QueryStatus, Md5Hash, Sha256Hash, FileType, FileSize, Signature," +
                "FirstSeen, LastSeen, UrlCount, UrlhausDownload, VirusTotal," +
                "Imphash, Ssdeep, Tlsh, Magika, Urls) VALUES (" +
                "@QueryStatus, @Md5Hash, @Sha256Hash, @FileType, @FileSize, @Signature," +
                "@FirstSeen, @LastSeen, @UrlCount, @UrlhausDownload, @VirusTotal," +
                "@Imphash, @Ssdeep, @Tlsh, @Magika, @Urls) SELECT last_insert_rowid();";
            return command;
        }
    }
    public class InsertFileGeneral : FabricCommand
    {
        public string CommandM()
        {
            const string command = "INSERT INTO FileGeneral(" +
                "Filename," +
                "DateTime," +
                "VirusTotalID," +
                "MetaDefenderId," +
                "URLHausId) VALUES(" +
                "@F," +
                "@D," +
                "@V," +
                "@M," +
                "@U)";
            return command;
        }
    }
    public class SelectFileVF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM FileChecks_VirusTotal WHERE Id = @Id";
            return command;
        }
    }

    public class SelectFileMF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM FileChecks_MetaDefender WHERE Id = @Id";
            return command;
        }
    }

    public class SelectFileUF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM FileChecks_URLhaus WHERE Id = @Id";
            return command;
        }
    }

    public class SelectFileF : FabricCommand
    {
        public string CommandM()
        {
            const string command = "SELECT * FROM UrlChecks_URLhaus WHERE Filename = @F";
            return command;
        }
    }

    public class FactoryClassCommands
    { 
        public FactoryClassCommands()
        { }

        public FabricCommand FabricMethod(string command)
        {
            return command.FormatedString() switch
            {
                "createtablevirustotaldomains" => new CreateTableVirusTotalDomainsF(),
                "createtablemetadefenderdomain" => new CreateTableMetaDefenderDomainF(),
                "createtableurlhausdomains" => new CreateTableURLHausDomainsF(),
                "createtablevirustotalurls" => new CreateTableVirusTotalUrlsF(),
                "createtablemetadefenderurls" => new CreateTableMetaDefenderUrlsF(),
                "createtableurlhausurls" => new CreateTableURLHausUrlsF(),
                "createtablevirustotalfiles" => new CreateTableVirusTotalFilesF(),
                "createtablemetadefenderfiles" => new CreateTableMetaDefenderFilesF(),
                "createtableurlhausfiles" => new CreateTableURLHausFilesF(),
                "insertvirustotalfile" => new InsertVirusTotalFileF(),
                "insertmetadefenderfile" => new InsertMetaDefenderFileF(),
                "inserturlhausfile" => new InsertURLHausFileF(),
                "createfilegeneral" => new CreateFileGeneralF(),
                "insertvirsuttotaldomain" => new InsertVirsutTotalDomainF(),
                "insertmetadefenderdomain" => new InsertMetaDefenderDomainF(),
                "inserturlhausdomain" => new InsertURLHausDomainF(),
                "insertvirustotalurl" => new InsertVirusTotalUrlF(),
                "insertmetadefenderurl" => new InsertMetaDefenderUrlF(),
                "inserturlhausurl" => new InsertURLHausUrlF(),
                "insertfilegeneral" => new InsertFileGeneral(),
                "createdomaingeneral" => new CrateDomainGeneralF(),
                "insertdomaingeneral" => new InsertDomainGeneralF(),
                "createurlgeneral" => new CreateTableUrlGeneralF(),
                "inserturlgeneral" => new InsertUrlGeneralF(),
                "selectdomains" => new SelectDomainsF(),
                "containsdomains" => new ContainsDomainsF(),
                "selectdomainv" => new SelectDomainVF(),
                "selectdomainm" => new SelectDomainMF(),
                "selectdomainu" => new SelectDomainUF(),
                "createmain" => new CreateMainF(),
                "insertmain" => new InsertMainF(),
                "containsurl" => new ContainsURLF(),
                "selectfiles" => new SelectFileF(),
                "selecturls" => new SelectURLsF(),
                "selecturlv" => new SelectURLVF(),
                "selecturlm" => new SelectURLMF(),
                "selecturlu" => new SelectURLUF(),
                "selectfilev" => new SelectFileVF(),
                "selectfilem" => new SelectFileMF(),
                "selectfileu" => new SelectFileUF(),
                _ => throw new InvalidOperationException($"Неизвестный нейминг команды: {command}")
            };
        }
    }
}
