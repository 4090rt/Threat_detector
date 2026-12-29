using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.DataBase.SelectRequest.SelectFiles
{
    public class SelectFileV
    {
        private readonly ILogger<SelectFileV> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectfilev";

        public SelectFileV(ILogger<SelectFileV> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedVirusTotalFileData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedVirusTotalFileData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedVirusTotalFileData
                        {
                            FileId = result["FileId"] != DBNull.Value ? result["FileId"].ToString() ?? string.Empty : string.Empty,
                            FileTypeName = result["FileTypeName"] != DBNull.Value ? result["FileTypeName"].ToString() ?? string.Empty : string.Empty,
                            Md5 = result["Md5"] != DBNull.Value ? result["Md5"].ToString() ?? string.Empty : string.Empty,
                            Sha1 = result["Sha1"] != DBNull.Value ? result["Sha1"].ToString() ?? string.Empty : string.Empty,
                            Sha256 = result["Sha256"] != DBNull.Value ? result["Sha256"].ToString() ?? string.Empty : string.Empty,
                            Ssdeep = result["Ssdeep"] != DBNull.Value ? result["Ssdeep"].ToString() ?? string.Empty : string.Empty,
                            Tlsh = result["Tlsh"] != DBNull.Value ? result["Tlsh"].ToString() ?? string.Empty : string.Empty,
                            Reputation = result["Reputation"] != DBNull.Value ? Convert.ToInt32(result["Reputation"]) : 0,
                            FileSize = result["FileSize"] != DBNull.Value ? Convert.ToInt64(result["FileSize"]) : 0,
                            FileType = result["FileType"] != DBNull.Value ? result["FileType"].ToString() ?? string.Empty : string.Empty,
                            FileTypeDescription = result["FileTypeDescription"] != DBNull.Value ? result["FileTypeDescription"].ToString() ?? string.Empty : string.Empty,
                            Magic = result["Magic"] != DBNull.Value ? result["Magic"].ToString() ?? string.Empty : string.Empty,
                            FirstSubmissionDate = result["FirstSubmissionDate"] != DBNull.Value ? Convert.ToInt64(result["FirstSubmissionDate"]) : 0,
                            LastSubmissionDate = result["LastSubmissionDate"] != DBNull.Value ? Convert.ToInt64(result["LastSubmissionDate"]) : 0,
                            LastAnalysisDate = result["LastAnalysisDate"] != DBNull.Value ? Convert.ToInt64(result["LastAnalysisDate"]) : 0,
                            LastModificationDate = result["LastModificationDate"] != DBNull.Value ? Convert.ToInt64(result["LastModificationDate"]) : 0,
                            TimesSubmitted = result["TimesSubmitted"] != DBNull.Value ? Convert.ToInt32(result["TimesSubmitted"]) : 0,
                            MaliciousCount = result["MaliciousCount"] != DBNull.Value ? Convert.ToInt32(result["MaliciousCount"]) : 0,
                            SuspiciousCount = result["SuspiciousCount"] != DBNull.Value ? Convert.ToInt32(result["SuspiciousCount"]) : 0,
                            UndetectedCount = result["UndetectedCount"] != DBNull.Value ? Convert.ToInt32(result["UndetectedCount"]) : 0,
                            HarmlessCount = result["HarmlessCount"] != DBNull.Value ? Convert.ToInt32(result["HarmlessCount"]) : 0,
                            TimeoutCount = result["TimeoutCount"] != DBNull.Value ? Convert.ToInt32(result["TimeoutCount"]) : 0,
                            TotalVotesHarmless = result["TotalVotesHarmless"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesHarmless"]) : 0,
                            TotalVotesMalicious = result["TotalVotesMalicious"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesMalicious"]) : 0,
                            Categories = result["Categories"] != DBNull.Value ? JsonSerializer.Deserialize<Dictionary<string, string>>(result["Categories"].ToString() ?? "{}") ?? new Dictionary<string, string>() : new Dictionary<string, string>(),
                            Tags = result["Tags"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["Tags"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            ThreatNames = result["ThreatNames"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["ThreatNames"].ToString() ?? "[]") ?? new List<string>() : new List<string>()
                        };
                        return data;
                    }
                }
                return new ParsedVirusTotalFileData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedVirusTotalFileData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
