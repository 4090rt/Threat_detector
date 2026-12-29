using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.DbTablesDataModel.Generals;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Parsers.ParseHostRequest;

namespace Threat_detector.DataBase.SelectRequest.SelectURLs
{
    public class SelectURLV
    {
        private readonly ILogger<SelectURLV> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selecturlv";

        public SelectURLV(ILogger<SelectURLV> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedVirusTotalUrlData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedVirusTotalUrlData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedVirusTotalUrlData
                        {
                            UrlId = result["UrlId"] != DBNull.Value ? result["UrlId"].ToString() ?? string.Empty : string.Empty,
                            UrlType = result["UrlType"] != DBNull.Value ? result["UrlType"].ToString() ?? string.Empty : string.Empty,
                            Url = result["Url"] != DBNull.Value ? result["Url"].ToString() ?? string.Empty : string.Empty,
                            LastFinalUrl = result["LastFinalUrl"] != DBNull.Value ? result["LastFinalUrl"].ToString() ?? string.Empty : string.Empty,
                            Reputation = result["Reputation"] != DBNull.Value ? Convert.ToInt32(result["Reputation"]) : 0,
                            Tld = result["Tld"] != DBNull.Value ? result["Tld"].ToString() ?? string.Empty : string.Empty,
                            WebCategory = result["WebCategory"] != DBNull.Value ? result["WebCategory"].ToString() ?? string.Empty : string.Empty,
                            Title = result["Title"] != DBNull.Value ? result["Title"].ToString() ?? string.Empty : string.Empty,
                            UserAgent = result["UserAgent"] != DBNull.Value ? result["UserAgent"].ToString() ?? string.Empty : string.Empty,
                            ProxyCountry = result["ProxyCountry"] != DBNull.Value ? result["ProxyCountry"].ToString() ?? string.Empty : string.Empty,
                            CreationDate = result["CreationDate"] != DBNull.Value ? Convert.ToInt64(result["CreationDate"]) : 0,
                            FirstSubmissionDate = result["FirstSubmissionDate"] != DBNull.Value ? Convert.ToInt64(result["FirstSubmissionDate"]) : 0,
                            LastSubmissionDate = result["LastSubmissionDate"] != DBNull.Value ? Convert.ToInt64(result["LastSubmissionDate"]) : 0,
                            TimesSubmitted = result["TimesSubmitted"] != DBNull.Value ? Convert.ToInt32(result["TimesSubmitted"]) : 0,
                            LastAnalysisDate = result["LastAnalysisDate"] != DBNull.Value ? Convert.ToInt64(result["LastAnalysisDate"]) : 0,
                            LastModificationDate = result["LastModificationDate"] != DBNull.Value ? Convert.ToInt64(result["LastModificationDate"]) : 0,
                            LastHttpResponseCode = result["LastHttpResponseCode"] != DBNull.Value ? Convert.ToInt32(result["LastHttpResponseCode"]) : 0,
                            LastHttpResponseContentLength = result["LastHttpResponseContentLength"] != DBNull.Value ? Convert.ToInt64(result["LastHttpResponseContentLength"]) : 0,
                            LastHttpResponseContentSha256 = result["LastHttpResponseContentSha256"] != DBNull.Value ? result["LastHttpResponseContentSha256"].ToString() ?? string.Empty : string.Empty,
                            Whois = result["Whois"] != DBNull.Value ? result["Whois"].ToString() ?? string.Empty : string.Empty,
                            MaliciousCount = result["MaliciousCount"] != DBNull.Value ? Convert.ToInt32(result["MaliciousCount"]) : 0,
                            SuspiciousCount = result["SuspiciousCount"] != DBNull.Value ? Convert.ToInt32(result["SuspiciousCount"]) : 0,
                            UndetectedCount = result["UndetectedCount"] != DBNull.Value ? Convert.ToInt32(result["UndetectedCount"]) : 0,
                            HarmlessCount = result["HarmlessCount"] != DBNull.Value ? Convert.ToInt32(result["HarmlessCount"]) : 0,
                            TimeoutCount = result["TimeoutCount"] != DBNull.Value ? Convert.ToInt32(result["TimeoutCount"]) : 0,
                            TotalVotesHarmless = result["TotalVotesHarmless"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesHarmless"]) : 0,
                            TotalVotesMalicious = result["TotalVotesMalicious"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesMalicious"]) : 0,
                            Categories = result["Categories"] != DBNull.Value ? JsonSerializer.Deserialize<Dictionary<string, string>>(result["Categories"].ToString() ?? "{}") ?? new Dictionary<string, string>() : new Dictionary<string, string>(),
                            Tags = result["Tags"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["Tags"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            ThreatNames = result["ThreatNames"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["ThreatNames"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            OutgoingLinks = result["OutgoingLinks"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["OutgoingLinks"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            RedirectionChain = result["RedirectionChain"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["RedirectionChain"].ToString() ?? "[]") ?? new List<string>() : new List<string>()
                        };
                        return data;
                    }
                }
                return new ParsedVirusTotalUrlData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalUrlData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
